#![allow(unreachable_pub)]
//! Reverse agent channel: the guest's `easyvm-agent` DIALS OUT to us, and we speak protocol v2 over
//! that accepted connection.
//!
//! WHY REVERSE: nothing can open a connection INTO the guest in the microvm pipeline (no per-port
//! DNAT), but the guest can always open an outbound one. So the agent dials the bridge
//! (`-connect 172.30.0.1:47590`) and the daemon LISTENS and ACCEPTS it — the exact direction easyvm's
//! daemon uses. The agent stays connect-only; this is the drop-in accept side.
//!
//! This is a trimmed port of easyemu's `agent_reverse.rs` (same wire, same proto) keeping the ops the
//! daemon serves: ping, info, exec(+job wait), shutdown. Ported so easy-hypervisor's control plane
//! gets real in-guest execution with no external dependency.
//!
//! CONCURRENCY: the wire is one stream, so a request/reply round trip is serialised under a mutex.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Generated protobuf module. `Frame` and all Request/Reply bodies live here.
pub(crate) mod pb {
    include!(concat!(env!("OUT_DIR"), "/easyvm.agent.v2.rs"));
}

use prost::Message;

/// Where the guest agent dials by default (the daemon listens here). Matches easyvm/easyemu.
pub(crate) const DEFAULT_REVERSE_PORT: u16 = 47590;

/// Largest frame either side will read (matches the agent's `maxFrame = 16 MiB`).
const MAX_FRAME: usize = 16 << 20;

#[derive(Debug)]
pub(crate) enum AgentError {
    Io(String),
    Proto(String),
    /// The guest agent answered with `ok=false`; the (code, message) are the guest's own refusal.
    Remote(String, String),
    NotConnected,
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::Io(e) => write!(f, "agent io: {e}"),
            AgentError::Proto(e) => write!(f, "agent protocol: {e}"),
            AgentError::Remote(c, m) => write!(f, "the guest agent refused: {c}: {m}"),
            AgentError::NotConnected => write!(f, "the guest agent has not connected yet"),
        }
    }
}
impl std::error::Error for AgentError {}
impl From<std::io::Error> for AgentError {
    fn from(e: std::io::Error) -> Self {
        AgentError::Io(e.to_string())
    }
}
impl From<prost::DecodeError> for AgentError {
    fn from(e: prost::DecodeError) -> Self {
        AgentError::Proto(e.to_string())
    }
}
impl From<prost::EncodeError> for AgentError {
    fn from(e: prost::EncodeError) -> Self {
        AgentError::Proto(e.to_string())
    }
}

// ---- Frame framing: varint length + protobuf Frame ----

fn read_frame<R: Read>(r: &mut R) -> Result<pb::Frame, AgentError> {
    let mut n: u64 = 0;
    let mut shift = 0u32;
    loop {
        let mut byte = [0u8; 1];
        r.read_exact(&mut byte)?;
        n |= ((byte[0] & 0x7f) as u64) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            return Err(AgentError::Proto("frame length varint too long".into()));
        }
    }
    if n == 0 {
        return Err(AgentError::Proto("zero-length frame".into()));
    }
    if n as usize > MAX_FRAME {
        return Err(AgentError::Proto("frame too large".into()));
    }
    let mut buf = vec![0u8; n as usize];
    r.read_exact(&mut buf)?;
    Ok(pb::Frame::decode(&buf[..])?)
}

fn write_frame<W: Write>(w: &mut W, frame: &pb::Frame) -> Result<(), AgentError> {
    let mut body = Vec::with_capacity(frame.encoded_len());
    frame.encode(&mut body)?;
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(AgentError::Proto("bad frame size".into()));
    }
    let mut v = body.len() as u64;
    let mut hdr = Vec::new();
    while v >= 0x80 {
        hdr.push((v as u8) | 0x80);
        v >>= 7;
    }
    hdr.push(v as u8);
    w.write_all(&hdr)?;
    w.write_all(&body)?;
    Ok(())
}

/// One accepted guest-agent connection, speaking protocol v2. Cloneable so the listener can hand a live
/// session to the daemon while keeping the accept loop running.
#[derive(Clone)]
pub(crate) struct AgentSession {
    inner: Arc<SessionInner>,
}

struct SessionInner {
    stream: Mutex<TcpStream>,
    next_id: AtomicU64,
    token: String,
    alive: AtomicBool,
}

impl AgentSession {
    pub fn new(stream: TcpStream, token: String) -> Self {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(120)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(120)));
        AgentSession {
            inner: Arc::new(SessionInner {
                stream: Mutex::new(stream),
                next_id: AtomicU64::new(0),
                token,
                alive: AtomicBool::new(true),
            }),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.inner.alive.load(Ordering::SeqCst)
    }

    fn round_trip(
        &self,
        req: pb::Request,
        timeout: std::time::Duration,
    ) -> Result<pb::Reply, AgentError> {
        let mut stream = self.inner.stream.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_alive() {
            return Err(AgentError::NotConnected);
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut req = req;
        req.auth = self.inner.token.clone();
        let frame = pb::Frame {
            id,
            msg: Some(pb::frame::Msg::Req(req)),
        };
        write_frame(&mut *stream, &frame)?;
        let _ = stream.set_read_timeout(Some(timeout));
        loop {
            let fr = match read_frame(&mut *stream) {
                Ok(f) => f,
                Err(e) => {
                    self.inner.alive.store(false, Ordering::SeqCst);
                    return Err(e);
                }
            };
            if fr.id != id {
                continue;
            }
            let Some(pb::frame::Msg::Reply(rep)) = fr.msg else {
                continue;
            };
            if !rep.ok {
                let (code, msg) = rep
                    .error
                    .map(|e| (e.code, e.message))
                    .unwrap_or_else(|| ("unknown".into(), String::new()));
                return Err(AgentError::Remote(code, msg));
            }
            return Ok(rep);
        }
    }

    // ---- ops ----

    pub fn ping(&self) -> Result<bool, AgentError> {
        let req = pb::Request {
            auth: String::new(),
            op: Some(pb::request::Op::Ping(pb::PingRequest {})),
        };
        let rep = self.round_trip(req, std::time::Duration::from_secs(15))?;
        Ok(matches!(rep.body, Some(pb::reply::Body::Ping(p)) if p.pong))
    }

    pub fn info(&self) -> Result<Info, AgentError> {
        let req = pb::Request {
            auth: String::new(),
            op: Some(pb::request::Op::Info(pb::InfoRequest {})),
        };
        let rep = self.round_trip(req, std::time::Duration::from_secs(15))?;
        let Some(pb::reply::Body::Info(i)) = rep.body else {
            return Err(AgentError::Proto("info returned no info body".into()));
        };
        Ok(Info {
            version: i.version,
            protocol: i.protocol,
            os: i.os,
            arch: i.arch,
            privileged: i.privileged,
            ops: i.ops,
        })
    }

    /// `exec` (op 12) then `job{wait}` (op 14): run a shell line or argv in the guest and collect its
    /// output and exit code.
    pub fn exec(
        &self,
        shell: &str,
        argv: &[String],
        timeout: std::time::Duration,
    ) -> Result<ExecResult, AgentError> {
        let exec = pb::ExecRequest {
            shell: if argv.is_empty() { shell.to_string() } else { String::new() },
            argv: argv.to_vec(),
            cwd: String::new(),
            env: Vec::new(),
            timeout_sec: timeout.as_secs() as u32,
            capture_output: true,
        };
        let req = pb::Request {
            auth: String::new(),
            op: Some(pb::request::Op::Exec(exec)),
        };
        let rep = self.round_trip(req, timeout)?;
        let Some(pb::reply::Body::Exec(e)) = rep.body else {
            return Err(AgentError::Proto("exec returned no exec body".into()));
        };
        let pid = e.pid;
        if pid == 0 {
            return Err(AgentError::Proto("exec returned no pid".into()));
        }
        let job = pb::Request {
            auth: String::new(),
            op: Some(pb::request::Op::Job(pb::JobRequest { pid, wait: true })),
        };
        let jrep = self.round_trip(job, timeout)?;
        let Some(pb::reply::Body::Job(j)) = jrep.body else {
            return Err(AgentError::Proto("job returned no job body".into()));
        };
        if j.state != "exited" {
            return Err(AgentError::Proto(format!("job state {:?} after wait", j.state)));
        }
        Ok(ExecResult {
            code: j.code,
            stdout: j.stdout,
            stderr: j.stderr,
        })
    }

    /// `shutdown` (op 24): ask the guest to power off (mode 0 = powerdown).
    pub fn shutdown(&self) -> Result<(), AgentError> {
        let req = pb::Request {
            auth: String::new(),
            op: Some(pb::request::Op::Shutdown(pb::ShutdownRequest { mode: 0 })),
        };
        let _ = self.round_trip(req, std::time::Duration::from_secs(15))?;
        Ok(())
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Info {
    pub version: String,
    pub protocol: u32,
    pub os: String,
    pub arch: String,
    pub privileged: bool,
    pub ops: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ExecResult {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The listener: binds the bridge address and accepts the guest agent's outbound connection. It keeps
/// only the LATEST connection: a guest that restarted its agent must not be shadowed by a stale one.
pub(crate) struct AgentListener {
    session: Arc<Mutex<Option<AgentSession>>>,
    local: std::net::SocketAddr,
    shutdown: Arc<AtomicBool>,
}

impl AgentListener {
    /// Bind `listen` (e.g. `172.30.0.1:47590` or `0.0.0.0:47590`) and start accepting in the
    /// background. `token` is the shared secret the guest presents (empty disables the check).
    pub fn bind(listen: &str, token: String) -> std::io::Result<AgentListener> {
        let listener = TcpListener::bind(listen)?;
        let local = listener.local_addr()?;
        let session = Arc::new(Mutex::new(None::<AgentSession>));
        let shutdown = Arc::new(AtomicBool::new(false));
        let sess = session.clone();
        let sd = shutdown.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if sd.load(Ordering::SeqCst) {
                    break;
                }
                match stream {
                    Ok(s) => {
                        let sess = sess.clone();
                        let token = token.clone();
                        std::thread::spawn(move || adopt_connection(s, sess, token));
                    }
                    Err(e) => eprintln!("easy-hypervisor: agent reverse accept failed: {e}"),
                }
            }
        });
        Ok(AgentListener { session, local, shutdown })
    }

    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local
    }

    /// The current live session, if a guest agent is connected and still answers.
    pub fn session(&self) -> Option<AgentSession> {
        let s = self.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        s.filter(|x| x.is_alive())
    }

    #[allow(dead_code)]
    pub fn close(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn adopt_connection(stream: TcpStream, slot: Arc<Mutex<Option<AgentSession>>>, token: String) {
    let sess = AgentSession::new(stream, token);
    if sess.ping().is_err() {
        eprintln!("easy-hypervisor: agent reverse: connection did not answer ping; ignoring");
        return;
    }
    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = g.as_ref() {
        old.inner.alive.store(false, Ordering::SeqCst);
    }
    *g = Some(sess);
    eprintln!("easy-hypervisor: agent reverse: guest agent connected and pinged");
}
