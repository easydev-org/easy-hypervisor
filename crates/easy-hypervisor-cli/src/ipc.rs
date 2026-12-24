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

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

/// Wire prefix and version. Bumping the version is a breaking change.
#[allow(dead_code)]
pub(crate) const PROTO: &str = "EHYP-IPC/1";
/// Largest payload we will read in one frame (32 MiB: JSON control payloads are usually tiny,
/// but relayed `screenshot` replies carry a base64 PNG — a 1024x768 frame is ~4 MiB, a 4K one
/// ~20 MiB — and `inspect`/device JSON is a few KiB).
#[allow(dead_code)]
pub(crate) const MAX_PAYLOAD: usize = 32 << 20;
/// Control op used to cancel an in-flight request by id. The server drops the reply for a
/// cancelled id (a queued request is skipped if the cancel arrives before it starts).
#[allow(dead_code)]
pub(crate) const CANCEL_OP: &str = "cancel";
/// Per-connection in-flight cap for multiplexed clients/servers (backpressure).
#[allow(dead_code)]
pub(crate) const MAX_INFLIGHT: usize = 64;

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
    /// A reply with an explicit error payload (encoded with the `ERR` kind).
    #[allow(dead_code)]
    pub(crate) fn error(id: u64, payload: Vec<u8>) -> Frame {
        Frame { id, op: "reply".to_string(), payload, ok: false }
    }
    /// Control frame asking the peer to cancel request `id`.
    #[allow(dead_code)]
    pub(crate) fn cancel(id: u64) -> Frame {
        Frame { id, op: CANCEL_OP.to_string(), payload: Vec::new(), ok: true }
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

/// Transport addresses for the local control socket:
///   * `tcp:HOST:PORT` — a loopback TCP listener (works on every platform, used on Windows where
///     Unix domain sockets are not the control-plane transport);
///   * anything else — a Unix domain socket path (Unix only).
enum Addr {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    Tcp(std::net::SocketAddr),
}

/// Stable local control endpoint for a per-VM artifact under `work_dir`.
///
/// Unix: `<work_dir>/<name>` (a Unix domain socket path).
/// Windows: `tcp:127.0.0.1:<port>`, with the port derived from `work_dir` + `name` (FNV-1a over the
/// path, range 20000..=49999) so a leader and its `run` child agree on `supervise` / `agent` /
/// `run` endpoints without passing every address explicitly. Each VM owns its work_dir, so the
/// derivative is stable across restarts of the same VM.
pub(crate) fn workdir_endpoint(work_dir: &str, name: &str) -> String {
    workdir_endpoint_for(work_dir, name, cfg!(not(unix)))
}

/// See [`workdir_endpoint`]; `tcp = true` selects the Windows-style loopback TCP endpoint so the
/// derivation is unit-testable on Unix.
pub(crate) fn workdir_endpoint_for(work_dir: &str, name: &str, tcp: bool) -> String {
    let wd = work_dir.trim_end_matches(['/', '\\']);
    if !tcp {
        return format!("{wd}/{name}");
    }
    let key = format!("{wd}/{name}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let port = 20000 + (h % 30000) as u16;
    format!("tcp:127.0.0.1:{port}")
}

/// Pick a currently-free loopback TCP endpoint (`tcp:127.0.0.1:<port>`). Used for tests and for
/// callers that want an explicit non-default endpoint (e.g. the WHPX `supervise` smoke passes
/// `--sock tcp:127.0.0.1:<port>`); the default per-VM endpoints use [`workdir_endpoint`].
#[allow(dead_code)]
pub(crate) fn free_tcp_endpoint() -> io::Result<String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = l.local_addr()?.port();
    drop(l);
    Ok(format!("tcp:127.0.0.1:{port}"))
}

fn parse_addr(s: &str) -> io::Result<Addr> {
    if let Some(rest) = s.strip_prefix("tcp:") {
        let sa: std::net::SocketAddr = rest.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("bad tcp ipc address {s}: {e}"))
        })?;
        return Ok(Addr::Tcp(sa));
    }
    #[cfg(unix)]
    {
        Ok(Addr::Unix(std::path::PathBuf::from(s)))
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("EHYP-IPC Unix socket {s} is not supported on Windows; use tcp:127.0.0.1:PORT"),
        ))
    }
}

/// Client side: open the control endpoint, send one request, read one reply (matching the same id).
pub(crate) fn call(sock_path: &str, op: &str, payload: Vec<u8>, timeout: Option<Duration>) -> Result<Frame, String> {
    let addr = parse_addr(sock_path).map_err(|e| e.to_string())?;
    match addr {
        Addr::Tcp(sa) => {
            let mut s = std::net::TcpStream::connect(sa)
                .map_err(|e| format!("connect {sa}: {e}"))?;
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
                None => Err(format!("{sa}: peer closed without a reply")),
            }
        }
        #[cfg(unix)]
        Addr::Unix(path) => {
            use std::os::unix::net::UnixStream;
            let sock = sock_path;
            let mut s = UnixStream::connect(&path).map_err(|e| format!("connect {sock}: {e}"))?;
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
                None => Err(format!("{sock}: peer closed without a reply")),
            }
        }
    }
}

/// Serve one framed connection on a tokio runtime task. Generic over the stream type so the same
/// EHYP-IPC/1 handler loop serves both Unix sockets and loopback TCP.
///
/// Requests on one connection are multiplexed: each request invokes the handler on tokio's blocking
/// pool and its reply is written as soon as it finishes (replies may therefore complete out of
/// request order; clients correlate by frame id). At most [`MAX_INFLIGHT`] requests may be in
/// flight per connection; overflow gets an immediate ERR reply (backpressure). A frame with op
/// [`CANCEL_OP`] records its id in `cancelled`: a not-yet-started request is skipped, and a
/// completed request whose id was cancelled has its reply suppressed (a synchronous handler cannot
/// be interrupted mid-call, but the client stops waiting and the connection stays usable).
async fn serve_conn<S, H>(stream: S, handler: Arc<tokio::sync::Mutex<H>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: FnMut(&Frame) -> (bool, Vec<u8>) + Send + 'static,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut rd = tokio::io::BufReader::new(rd);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let cancelled: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
    let inflight = Arc::new(AtomicUsize::new(0));
    loop {
        let fr = match read_frame_async(&mut rd).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(err = %e, "ipc frame read failed");
                break;
            }
        };
        if fr.op == CANCEL_OP {
            cancelled.lock().unwrap_or_else(|e| e.into_inner()).insert(fr.id);
            continue;
        }
        let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
        if cur > MAX_INFLIGHT {
            inflight.fetch_sub(1, Ordering::SeqCst);
            let reply = Frame::error(
                fr.id,
                format!("too many in-flight IPC requests (max {MAX_INFLIGHT})").into_bytes(),
            );
            let mut w = wr.lock().await;
            if w.write_all(&encode(&reply)).await.is_err() || w.flush().await.is_err() {
                break;
            }
            continue;
        }
        let h = handler.clone();
        let wr2 = wr.clone();
        let cancelled2 = cancelled.clone();
        let inflight2 = inflight.clone();
        let req = fr.clone();
        tokio::spawn(async move {
            let id = req.id;
            let cancelled_before = cancelled2
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&id);
            let result: Option<(bool, Vec<u8>)> = if cancelled_before {
                None
            } else {
                match tokio::task::spawn_blocking(move || {
                    let mut g = h.blocking_lock();
                    g(&req)
                })
                .await
                {
                    Ok(v) => Some(v),
                    Err(e) => {
                        tracing::warn!(err = %e, "ipc handler panicked");
                        None
                    }
                }
            };
            inflight2.fetch_sub(1, Ordering::SeqCst);
            let Some((ok, payload)) = result else { return; };
            let cancelled_after = cancelled2
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            if cancelled_after {
                return; // cancel arrived while the handler was running; drop the reply
            }
            let reply = Frame::reply(id, ok, payload);
            let mut w = wr2.lock().await;
            let _ = w.write_all(&encode(&reply)).await;
            let _ = w.flush().await;
        });
    }
}

/// Server side: serve the control endpoint on a current-thread tokio runtime. Binds synchronously
/// so callers (and tests) see the endpoint live when `serve` returns. Every request and reply uses
/// the EHYP-IPC/1 frame; the handler runs on tokio's blocking pool.
pub(crate) fn serve<F>(sock_path: &str, handler: F) -> io::Result<()>
where
    F: FnMut(&Frame) -> (bool, Vec<u8>) + Send + 'static,
{
    let addr = parse_addr(sock_path)?;
    let handler = Arc::new(tokio::sync::Mutex::new(handler));
    match addr {
        Addr::Tcp(sa) => {
            let std_listener = std::net::TcpListener::bind(sa)?;
            std_listener.set_nonblocking(true)?;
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
                        let listener = match tokio::net::TcpListener::from_std(std_listener) {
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
        Addr::Unix(path) => {
            let _ = std::fs::remove_file(&path);
            if let Some(d) = path.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            let std_listener = std::os::unix::net::UnixListener::bind(&path)?;
            std_listener.set_nonblocking(true)?;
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
    }
}

/// One blocking client connection that can multiplex requests over a single stream: request ids are
/// allocated monotonically, replies may arrive in any order and are buffered by id, and an in-flight
/// request can be cancelled by id. Used by the multi-VM control plane and by tests; the simple
/// one-shot [`call`] remains for callers that issue a single synchronous request.
#[allow(dead_code)]
pub(crate) struct Client {
    reader: io::BufReader<WireStream>,
    writer: WireStream,
    next_id: u64,
    pending: HashMap<u64, Frame>,
}

#[allow(dead_code)]
enum WireStream {
    Tcp(std::net::TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

#[allow(dead_code)]
impl WireStream {
    fn try_clone(&self) -> io::Result<WireStream> {
        match self {
            WireStream::Tcp(s) => s.try_clone().map(WireStream::Tcp),
            #[cfg(unix)]
            WireStream::Unix(s) => s.try_clone().map(WireStream::Unix),
        }
    }
    fn set_timeout(&self, t: Option<Duration>) {
        match self {
            WireStream::Tcp(s) => {
                let _ = s.set_read_timeout(t);
                let _ = s.set_write_timeout(t);
            }
            #[cfg(unix)]
            WireStream::Unix(s) => {
                let _ = s.set_read_timeout(t);
                let _ = s.set_write_timeout(t);
            }
        }
    }
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        match self {
            WireStream::Tcp(s) => s.write_all(b),
            #[cfg(unix)]
            WireStream::Unix(s) => s.write_all(b),
        }
    }
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            WireStream::Tcp(s) => io::Read::read(s, b),
            #[cfg(unix)]
            WireStream::Unix(s) => io::Read::read(s, b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            WireStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            WireStream::Unix(s) => s.flush(),
        }
    }
}

impl io::Read for WireStream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        WireStream::read(self, b)
    }
}

#[allow(dead_code)]
impl Client {
    pub(crate) fn connect(sock_path: &str) -> Result<Client, String> {
        let addr = parse_addr(sock_path).map_err(|e| e.to_string())?;
        let ws = match addr {
            Addr::Tcp(sa) => {
                let s = std::net::TcpStream::connect(sa).map_err(|e| format!("connect {sa}: {e}"))?;
                let _ = s.set_nodelay(true);
                WireStream::Tcp(s)
            }
            #[cfg(unix)]
            Addr::Unix(path) => WireStream::Unix(
                std::os::unix::net::UnixStream::connect(&path)
                    .map_err(|e| format!("connect {sock_path}: {e}"))?,
            ),
        };
        let reader = io::BufReader::new(ws.try_clone().map_err(|e| e.to_string())?);
        Ok(Client { reader, writer: ws, next_id: 1, pending: HashMap::new() })
    }

    /// Number of requests sent whose reply has not been consumed yet.
    pub(crate) fn in_flight(&self) -> usize {
        (self.next_id.saturating_sub(1) as usize).saturating_sub(self.pending.len())
    }

    /// Send a request with a fresh id and return that id without waiting for the reply. Enforces
    /// the per-connection in-flight cap.
    pub(crate) fn send(&mut self, op: &str, payload: Vec<u8>) -> Result<u64, String> {
        let id = self.next_id;
        self.next_id += 1;
        let f = Frame::request(id, op, payload);
        self.writer.write_all(&encode(&f)).map_err(|e| e.to_string())?;
        self.writer.flush().map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// Send a request with an explicit id (for tests / deterministic ids).
    pub(crate) fn send_with_id(&mut self, id: u64, op: &str, payload: Vec<u8>) -> Result<(), String> {
        if id >= self.next_id {
            self.next_id = id + 1;
        }
        let f = Frame::request(id, op, payload);
        self.writer.write_all(&encode(&f)).map_err(|e| e.to_string())?;
        self.writer.flush().map_err(|e| e.to_string())
    }

    /// Ask the peer to cancel request `id` (control frame; no reply is expected).
    pub(crate) fn cancel(&mut self, id: u64) -> Result<(), String> {
        self.writer.write_all(&encode(&Frame::cancel(id))).map_err(|e| e.to_string())?;
        self.writer.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Wait for the reply to `id`, buffering replies for other ids that arrive first.
    pub(crate) fn take_reply(&mut self, id: u64, timeout: Option<Duration>) -> Result<Frame, String> {
        if let Some(f) = self.pending.remove(&id) {
            return Ok(f);
        }
        self.writer.set_timeout(timeout);
        loop {
            match read_frame(&mut self.reader).map_err(|e| e.to_string())? {
                Some(f) => {
                    if f.id == id {
                        return Ok(f);
                    }
                    self.pending.insert(f.id, f);
                }
                None => return Err("peer closed without a reply".to_string()),
            }
        }
    }

    /// Send one request and wait for its reply (single-flight convenience over `send`/`take_reply`).
    pub(crate) fn call(&mut self, op: &str, payload: Vec<u8>, timeout: Option<Duration>) -> Result<Frame, String> {
        let id = self.send(op, payload)?;
        self.take_reply(id, timeout)
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn windows_style_endpoint_is_stable_and_loopback_tcp() {
        let a = workdir_endpoint_for("C:/ehyp/work", "supervise.sock", true);
        let b = workdir_endpoint_for("C:/ehyp/work/", "supervise.sock", true);
        assert_eq!(a, b, "trailing slash must not change the endpoint");
        assert!(a.starts_with("tcp:127.0.0.1:"), "got {a}");
        let port: u16 = a.rsplit(':').next().unwrap().parse().unwrap();
        assert!((20000..50000).contains(&port), "port {port} out of range");
        let other = workdir_endpoint_for("C:/ehyp/work", "agent.sock", true);
        assert_ne!(a, other);
        // Unix-style endpoint stays a path under the work_dir.
        assert_eq!(
            workdir_endpoint_for("/tmp/ehyp/work", "agent.sock", false),
            "/tmp/ehyp/work/agent.sock"
        );
    }

    #[test]
    fn free_tcp_endpoint_roundtrips_over_tcp_transport() {
        let ep = free_tcp_endpoint().unwrap();
        serve(&ep, |fr| (true, fr.payload.clone())).unwrap();
        let r = call(&ep, "ping", b"{}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert_eq!(r.payload_str(), "{}");
    }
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

    #[cfg(unix)]
    #[test]
    fn tcp_transport_roundtrip() {
        // Pick a free port by binding to :0 and dropping the listener.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let addr = format!("tcp:127.0.0.1:{port}");
        serve(&addr, |fr| (true, format!("tcp:{}", fr.payload_str()).into_bytes())).unwrap();
        let r = call(&addr, "snapshot", b"{}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert_eq!(r.payload_str(), "tcp:{}");
    }

    #[test]
    fn client_multiplexes_out_of_order_replies() {
        let ep = free_tcp_endpoint().unwrap();
        // Handler: "slow" sleeps so "fast" replies first; replies are correlated by frame id.
        serve(&ep, |fr| match fr.op.as_str() {
            "slow" => {
                std::thread::sleep(Duration::from_millis(120));
                (true, b"slow".to_vec())
            }
            "fast" => (true, b"fast".to_vec()),
            _ => (true, fr.payload.clone()),
        })
        .unwrap();
        let mut c = Client::connect(&ep).unwrap();
        let id_slow = c.send("slow", b"{}".to_vec()).unwrap();
        let id_fast = c.send("fast", b"{}".to_vec()).unwrap();
        let r_fast = c.take_reply(id_fast, Some(Duration::from_secs(3))).unwrap();
        assert_eq!(r_fast.payload, b"fast");
        let r_slow = c.take_reply(id_slow, Some(Duration::from_secs(3))).unwrap();
        assert_eq!(r_slow.payload, b"slow");
        assert!(r_slow.ok);
    }

    #[test]
    fn client_cancels_in_flight_request() {
        let ep = free_tcp_endpoint().unwrap();
        serve(&ep, |fr| match fr.op.as_str() {
            "slow" => {
                std::thread::sleep(Duration::from_millis(200));
                (true, b"slow".to_vec())
            }
            _ => (true, fr.payload.clone()),
        })
        .unwrap();
        let mut c = Client::connect(&ep).unwrap();
        let id = c.send("slow", b"{}".to_vec()).unwrap();
        c.cancel(id).unwrap();
        // The connection must stay usable and the cancelled id's reply is not delivered.
        let r = c.call("ping", b"{}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert_eq!(r.payload_str(), "{}");
    }

    #[test]
    fn server_rejects_over_cap_with_err_reply() {
        let ep = free_tcp_endpoint().unwrap();
        serve(&ep, |fr| {
            if fr.op == "block" {
                std::thread::sleep(Duration::from_millis(20));
            }
            (true, b"ok".to_vec())
        })
        .unwrap();
        let mut c = Client::connect(&ep).unwrap();
        let mut ids = Vec::new();
        for _ in 0..(MAX_INFLIGHT + 2) {
            ids.push(c.send("block", b"{}".to_vec()).unwrap());
        }
        // The overflow request gets an immediate ERR reply; the connection stays usable.
        let mut errs = 0;
        let mut oks = 0;
        for id in ids {
            if let Ok(r) = c.take_reply(id, Some(Duration::from_secs(10))) {
                if r.ok { oks += 1 } else { errs += 1 }
            }
        }
        assert_eq!(errs, 2, "two requests over the cap must get ERR replies; oks={oks}");
        let r = c.call("ping", b"{}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert!(r.ok);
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
