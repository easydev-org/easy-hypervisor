//! Host-side EVRP client over the private evio-channel device (`1af4:106a`).
//!
//! The guest shim (`evcore`) runs the EVRP [`crate::rpc_server::RpcServer`](https://github.com/easydev-org/easy-vm-virtio)
//! over evio-channel: it connects the channel to the host target configured by
//! `[virtio.evio-channel] listen`, then serves EVRP requests on that raw byte stream.
//!
//! `listen = "evrp:"` (or `"evrp"` / `"inproc:evrp"`) asks ehyp to start an in-process host bridge:
//! a loopback listener owned by this module. The evio-channel device connects to it on guest
//! CONNECT, and this module speaks EVRP as the CLIENT (PING / INFO / FS_* / EXEC / JOB / KILL /
//! SHUTDOWN / SET_DISPLAY). That replaces the old reverse `easyvm-agent` TCP channel entirely.
//!
//! Raw bytes that are not EVRP frames (the evio-channel device self-test string) are echoed back,
//! so the guest's `EVIO_CHANNEL_TEST` remains meaningful even with the internal bridge.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
type IoStream = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
type IoStream = std::net::TcpStream;

pub mod kind {
    pub const PING: u8 = 1;
    pub const INFO: u8 = 2;
    pub const FS_READ: u8 = 3;
    pub const FS_WRITE: u8 = 4;
    pub const FS_STAT: u8 = 5;
    pub const FS_LIST: u8 = 6;
    pub const SHUTDOWN: u8 = 7;
    pub const FS_DELETE: u8 = 8;
    pub const EXEC: u8 = 9;
    pub const EXEC_STATUS: u8 = 10;
    pub const JOB: u8 = 11;
    pub const KILL: u8 = 12;
    pub const AUTH: u8 = 13;
    pub const SET_DISPLAY: u8 = 14;
    /// evio extension: fixed GPU refresh rate (u32 fps; 0 = default) -> i32 status.
    pub const GPU_FPS: u8 = 15;
    /// evio extension: hot-plug a virtual display (u32 scanout, u32 w, u32 h) -> i32 status.
    pub const DISPLAY_ADD: u8 = 16;
    /// evio extension: unplug a virtual display (u32 scanout) -> i32 status.
    pub const DISPLAY_REMOVE: u8 = 17;
    /// evio extension: sound quality (u32 rate_hz, u32 bits, u32 channels) -> i32 status.
    pub const SND_PARAMS: u8 = 18;
    /// evio extension: input report rate (u32 hz) -> i32 status.
    pub const INPUT_RATE: u8 = 19;
}

const EVRP_MAGIC: &[u8; 4] = b"EVRP";
const EVRP_VERSION: u8 = 1;
const EVRP_HDR: usize = 14;

struct Session {
    writer: Mutex<IoStream>,
    pending: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    seq: AtomicU32,
    call_lock: Mutex<()>,
}

static SESSION: Mutex<Option<Arc<Session>>> = Mutex::new(None);

fn encode_frame(kind: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(EVRP_HDR + payload.len());
    f.extend_from_slice(EVRP_MAGIC);
    f.push(EVRP_VERSION);
    f.push(kind);
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(payload);
    f
}

fn reader_loop(mut reader: IoStream, sess: Arc<Session>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 64 * 1024];
    loop {
        let n = match reader.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        loop {
            if buf.is_empty() {
                break;
            }
            if buf.len() < 4 {
                break;
            }
            if &buf[..4] != EVRP_MAGIC {
                // Not EVRP: the evio-channel self-test payload. Echo it back verbatim so the
                // guest's channel self-test still sees a response.
                let data = std::mem::take(&mut buf);
                let mut w = sess.writer.lock().unwrap_or_else(|e| e.into_inner());
                let _ = w.write_all(&data);
                let _ = w.flush();
                continue;
            }
            if buf.len() < EVRP_HDR {
                break;
            }
            if buf[4] != EVRP_VERSION {
                buf.drain(..4);
                continue;
            }
            let seq = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);
            let len = u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]) as usize;
            if len > 16 * 1024 * 1024 {
                buf.clear();
                break;
            }
            if buf.len() < EVRP_HDR + len {
                break;
            }
            let payload = buf[EVRP_HDR..EVRP_HDR + len].to_vec();
            buf.drain(..EVRP_HDR + len);
            let tx = sess.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&seq);
            if let Some(tx) = tx {
                let _ = tx.send(payload);
            }
        }
    }
    // Drop any in-flight waiters so a reconnect fails fast instead of waiting for the timeout.
    sess.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn install_session(stream: IoStream) {
    let reader = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let sess = Arc::new(Session {
        writer: Mutex::new(stream),
        pending: Mutex::new(HashMap::new()),
        seq: AtomicU32::new(0),
        call_lock: Mutex::new(()),
    });
    // A guest reconnect (e.g. after the evio-channel self-test tears the stream down) replaces the
    // session; close the previous socket so its reader thread exits instead of lingering.
    if let Some(old) = SESSION.lock().unwrap_or_else(|e| e.into_inner()).replace(sess.clone()) {
        let w = old.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.shutdown(std::net::Shutdown::Both);
    }
    std::thread::Builder::new()
        .name("evio-evrp-reader".into())
        .spawn(move || reader_loop(reader, sess))
        .ok();
}

/// Start the in-process EVRP bridge and return the evio-channel target spec (`unix:<path>` or
/// `tcp:127.0.0.1:<port>` on non-Unix) to feed to `ForwardTarget::parse`.
pub fn start_bridge(work_dir: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        let dir = if work_dir.trim().is_empty() { "/tmp" } else { work_dir };
        let _ = std::fs::create_dir_all(dir);
        let path = std::path::PathBuf::from(dir).join("evio-evrp.sock");
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path)
            .map_err(|e| format!("bind evio EVRP bridge {}: {e}", path.display()))?;
        std::thread::Builder::new()
            .name("evio-evrp-bridge".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(s) => install_session(s),
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("spawn evio EVRP bridge: {e}"))?;
        Ok(format!("unix:{}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = work_dir;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind evio EVRP bridge: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        std::thread::Builder::new()
            .name("evio-evrp-bridge".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(s) => install_session(s),
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("spawn evio EVRP bridge: {e}"))?;
        Ok(format!("tcp:{addr}"))
    }
}

/// Resolve an evio-channel `config.listen` spec. `evrp:` (and aliases) starts the in-process
/// bridge; every other scheme (`unix:`/`tcp:`) is an external target as before.
pub fn prepare_target(work_dir: &str, spec: &str) -> Result<crate::net_forward::ForwardTarget, String> {
    let s = spec.trim();
    let resolved = if matches!(s, "evrp:" | "evrp" | "inproc:evrp" | "inproc:") {
        start_bridge(work_dir)?
    } else {
        s.to_string()
    };
    crate::net_forward::ForwardTarget::parse(&resolved)
}

fn current_session() -> Result<Arc<Session>, String> {
    SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| {
            "no evio-channel EVRP session: the guest's evcore has not connected on evio-channel yet"
                .to_string()
        })
}

/// Send one EVRP request and wait for the matching reply payload.
pub fn call(kind: u8, payload: &[u8], timeout_secs: u64) -> Result<Vec<u8>, String> {
    let sess = current_session()?;
    let _guard = sess.call_lock.lock().unwrap_or_else(|e| e.into_inner());
    let seq = sess.seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let frame = encode_frame(kind, seq, payload);
    let (tx, rx) = mpsc::channel();
    sess.pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(seq, tx);
    if let Err(e) = sess
        .writer
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .write_all(&frame)
    {
        sess.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&seq);
        return Err(format!("evio EVRP write: {e}"));
    }
    match rx.recv_timeout(Duration::from_secs(timeout_secs.max(1))) {
        Ok(p) => Ok(p),
        Err(_) => {
            sess.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&seq);
            Err("evio EVRP request timed out".to_string())
        }
    }
}

// ---- payload codec -------------------------------------------------------------------------

pub fn put_blob(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&(b.len() as u32).to_le_bytes());
    v.extend_from_slice(b);
}

struct Cur<'a> {
    b: &'a [u8],
    off: usize,
}
impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, off: 0 }
    }
    fn u8(&mut self) -> Result<u8, String> {
        if self.off + 1 > self.b.len() {
            return Err("truncated EVRP reply".into());
        }
        let v = self.b[self.off];
        self.off += 1;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32, String> {
        if self.off + 4 > self.b.len() {
            return Err("truncated EVRP reply".into());
        }
        let v = u32::from_le_bytes(self.b[self.off..self.off + 4].try_into().unwrap());
        self.off += 4;
        Ok(v)
    }
    fn i32(&mut self) -> Result<i32, String> {
        Ok(self.u32()? as i32)
    }
    fn u64(&mut self) -> Result<u64, String> {
        if self.off + 8 > self.b.len() {
            return Err("truncated EVRP reply".into());
        }
        let v = u64::from_le_bytes(self.b[self.off..self.off + 8].try_into().unwrap());
        self.off += 8;
        Ok(v)
    }
    fn blob(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        if self.off + n > self.b.len() {
            return Err("truncated EVRP reply blob".into());
        }
        let v = &self.b[self.off..self.off + n];
        self.off += n;
        Ok(v)
    }
}

#[derive(Debug, Default, Clone)]
pub struct Info {
    pub os: String,
    pub version: String,
    pub arch: String,
    pub privileged: bool,
    pub ops: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ExecResult {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub fn ping() -> Result<(), String> {
    call(kind::PING, &[], 15)?;
    Ok(())
}

pub fn info() -> Result<Info, String> {
    let r = call(kind::INFO, &[], 15)?;
    let mut c = Cur::new(&r);
    let os = String::from_utf8_lossy(c.blob()?).into_owned();
    let version = String::from_utf8_lossy(c.blob()?).into_owned();
    let arch = String::from_utf8_lossy(c.blob()?).into_owned();
    let privileged = c.u8()? != 0;
    let n = c.u32()? as usize;
    let mut ops = Vec::with_capacity(n.min(128));
    for _ in 0..n.min(1024) {
        ops.push(String::from_utf8_lossy(c.blob()?).into_owned());
    }
    Ok(Info { os, version, arch, privileged, ops })
}

pub fn read_file(path: &str) -> Result<Vec<u8>, String> {
    const CHUNK: u32 = 32768;
    let mut out = Vec::new();
    let mut off: u64 = 0;
    loop {
        let mut p = Vec::new();
        put_blob(&mut p, path.as_bytes());
        p.extend_from_slice(&off.to_le_bytes());
        p.extend_from_slice(&CHUNK.to_le_bytes());
        let r = call(kind::FS_READ, &p, 30)?;
        let mut c = Cur::new(&r);
        let st = c.i32()?;
        let data = c.blob()?;
        if st < 0 {
            return Err(format!("evio EVRP FS_READ {path}: status {st}"));
        }
        out.extend_from_slice(data);
        off += data.len() as u64;
        if data.len() < CHUNK as usize || data.is_empty() {
            break;
        }
        if out.len() > 256 * 1024 * 1024 {
            return Err("file too large for EVRP FS_READ".into());
        }
    }
    Ok(out)
}

pub fn write_file(path: &str, data: &[u8]) -> Result<u64, String> {
    const CHUNK: usize = 32768;
    let mut off: u64 = 0;
    let mut written_total: u64 = 0;
    loop {
        let end = (off as usize + CHUNK).min(data.len());
        let chunk = &data[off as usize..end];
        let mut p = Vec::new();
        put_blob(&mut p, path.as_bytes());
        p.extend_from_slice(&off.to_le_bytes());
        put_blob(&mut p, chunk);
        let r = call(kind::FS_WRITE, &p, 30)?;
        let mut c = Cur::new(&r);
        let st = c.i32()?;
        let wrote = c.u32()? as usize;
        if st < 0 {
            return Err(format!("evio EVRP FS_WRITE {path}: status {st}"));
        }
        if wrote == 0 && !chunk.is_empty() {
            return Err(format!("evio EVRP FS_WRITE {path}: 0 bytes written"));
        }
        off += wrote as u64;
        written_total += wrote as u64;
        if off as usize >= data.len() {
            break;
        }
    }
    Ok(written_total)
}

pub fn delete_file(path: &str) -> Result<(), String> {
    let mut p = Vec::new();
    put_blob(&mut p, path.as_bytes());
    p.push(0); // non-recursive
    let r = call(kind::FS_DELETE, &p, 30)?;
    let mut c = Cur::new(&r);
    let st = c.i32()?;
    if st < 0 {
        return Err(format!("evio EVRP FS_DELETE {path}: status {st}"));
    }
    Ok(())
}

pub fn list_dir(path: &str) -> Result<Vec<String>, String> {
    let mut p = Vec::new();
    put_blob(&mut p, path.as_bytes());
    let r = call(kind::FS_LIST, &p, 30)?;
    let mut c = Cur::new(&r);
    let st = c.i32()?;
    let blob = c.blob()?;
    if st < 0 {
        return Err(format!("evio EVRP FS_LIST {path}: status {st}"));
    }
    let mut lc = Cur::new(blob);
    let n = lc.u32()? as usize;
    let mut names = Vec::with_capacity(n.min(4096));
    for _ in 0..n.min(100_000) {
        names.push(String::from_utf8_lossy(lc.blob()?).into_owned());
    }
    Ok(names)
}

fn encode_exec(shell: &str, argv: &[String], cwd: &str, env: &[String], timeout_secs: u32) -> Vec<u8> {
    let mut p = Vec::new();
    put_blob(&mut p, shell.as_bytes());
    p.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    for a in argv {
        put_blob(&mut p, a.as_bytes());
    }
    put_blob(&mut p, cwd.as_bytes());
    p.extend_from_slice(&(env.len() as u32).to_le_bytes());
    for e in env {
        put_blob(&mut p, e.as_bytes());
    }
    p.extend_from_slice(&timeout_secs.to_le_bytes());
    p
}

pub fn exec(shell: &str, argv: &[String], cwd: &str, env: &[String], timeout_secs: u64) -> Result<ExecResult, String> {
    let t = timeout_secs.max(1) as u32;
    let p = encode_exec(shell, argv, cwd, env, t);
    let r = call(kind::EXEC, &p, 15)?;
    let mut c = Cur::new(&r);
    let st = c.i32()?;
    let pid = c.u64()?;
    if st < 0 {
        return Err(format!("evio EVRP EXEC: status {st}"));
    }
    let deadline = Instant::now() + Duration::from_secs(t as u64 + 3);
    loop {
        let mut jp = Vec::new();
        jp.extend_from_slice(&pid.to_le_bytes());
        jp.push(0); // wait = false; poll from the host so one request cannot pin the guest
        let jr = match call(kind::JOB, &jp, 30) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let mut jc = Cur::new(&jr);
        let jst = jc.i32()?;
        if jst < 0 {
            return Err(format!("evio EVRP JOB {pid}: status {jst}"));
        }
        let state = jc.blob()?;
        let code = jc.i32()?;
        let out = jc.blob()?.to_vec();
        let err = jc.blob()?.to_vec();
        let _out_trunc = jc.u8()?;
        let _err_trunc = jc.u8()?;
        if state == b"exited" {
            return Ok(ExecResult { code, stdout: out, stderr: err });
        }
        if Instant::now() >= deadline {
            let mut kp = Vec::new();
            kp.extend_from_slice(&pid.to_le_bytes());
            let _ = call(kind::KILL, &kp, 5);
            return Err(format!("evio EVRP EXEC timed out after {timeout_secs}s"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn shutdown(mode: u8) -> Result<(), String> {
    let r = call(kind::SHUTDOWN, &[mode], 15)?;
    let mut c = Cur::new(&r);
    let st = c.i32()?;
    if st < 0 {
        return Err(format!("evio EVRP SHUTDOWN: status {st}"));
    }
    Ok(())
}

pub fn set_display(width: u32, height: u32) -> Result<(), String> {
    let mut p = Vec::new();
    p.extend_from_slice(&width.to_le_bytes());
    p.extend_from_slice(&height.to_le_bytes());
    let r = call(kind::SET_DISPLAY, &p, 15)?;
    let mut c = Cur::new(&r);
    let st = c.i32()?;
    if st < 0 {
        return Err(format!("evio EVRP SET_DISPLAY: status {st}"));
    }
    Ok(())
}

pub fn gpu_fps(fps: u32) -> Result<(), String> {
    let r = call(kind::GPU_FPS, &fps.to_le_bytes(), 15)?;
    let st = Cur::new(&r).i32()?;
    if st < 0 {
        return Err(format!("evio EVRP GPU_FPS: status {st}"));
    }
    Ok(())
}

pub fn display_add(scanout: u32, width: u32, height: u32) -> Result<(), String> {
    let mut p = Vec::new();
    p.extend_from_slice(&scanout.to_le_bytes());
    p.extend_from_slice(&width.to_le_bytes());
    p.extend_from_slice(&height.to_le_bytes());
    let r = call(kind::DISPLAY_ADD, &p, 15)?;
    let st = Cur::new(&r).i32()?;
    if st < 0 {
        return Err(format!("evio EVRP DISPLAY_ADD: status {st}"));
    }
    Ok(())
}

pub fn display_remove(scanout: u32) -> Result<(), String> {
    let r = call(kind::DISPLAY_REMOVE, &scanout.to_le_bytes(), 15)?;
    let st = Cur::new(&r).i32()?;
    if st < 0 {
        return Err(format!("evio EVRP DISPLAY_REMOVE: status {st}"));
    }
    Ok(())
}

pub fn snd_params(rate_hz: u32, bits: u32, channels: u32) -> Result<(), String> {
    let mut p = Vec::new();
    p.extend_from_slice(&rate_hz.to_le_bytes());
    p.extend_from_slice(&bits.to_le_bytes());
    p.extend_from_slice(&channels.to_le_bytes());
    let r = call(kind::SND_PARAMS, &p, 15)?;
    let st = Cur::new(&r).i32()?;
    if st < 0 {
        return Err(format!("evio EVRP SND_PARAMS: status {st}"));
    }
    Ok(())
}

pub fn input_rate(hz: u32) -> Result<(), String> {
    let r = call(kind::INPUT_RATE, &hz.to_le_bytes(), 15)?;
    let st = Cur::new(&r).i32()?;
    if st < 0 {
        return Err(format!("evio EVRP INPUT_RATE: status {st}"));
    }
    Ok(())
}
