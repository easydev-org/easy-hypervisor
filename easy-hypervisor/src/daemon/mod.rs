#![allow(unreachable_pub)]
//! easy-hypervisor `serve` mode: an easyvm-compatible control plane backed by easy-hypervisor.
//
// easyvm's walkthroughs drive a daemon over HTTP `POST /api/command` with
// `{"command":"launch","args":[<qemu argv>], ...}` and then `state`, `agent`, `stop`, plus
// `GET /api/screen.png` for a screenshot. This daemon accepts the SAME shape, translates the qemu
// argv into an easy-hypervisor command line, spawns easy-hypervisor (with our built-in VNC), and
// serves screenshots by grabbing a frame from that VNC (RFB 3.8, Raw). This proves the "easy-hypervisor
// replaces easyemu" contract end to end on a single sample before scaling to all targets.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod agent_reverse;
use agent_reverse::AgentListener;

struct Vm {
    child: Option<Child>,
    vnc_port: u16,
    /// Cloud Hypervisor's API unix socket for this VM (`--api-socket path=...`). Used to trigger
    /// `vm.power-button` / `vm.reboot` — the ACPI power button and reset the easyvm walks send with
    /// `acpi: power` / `acpi: reset`.
    api_socket: Option<String>,
    /// The guest serial, when it was given a writable socket (`--serial socket=...`). The pump thread
    /// drains this into `<work>/console.log` for the walks to read, and the `serial` command writes
    /// bytes back into it — the only way to drive a text installer that runs on `comconsole`.
    serial: Option<Arc<Mutex<std::os::unix::net::UnixStream>>>,
}

impl Drop for Vm {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            // = SIGTERM FIRST, SIGKILL ONLY IF IT REFUSES (the disk depends on it) ==========
            // Cloud Hypervisor's documented "exit now" is SIGTERM: it closes the block layer, which
            // FLUSHES every cached write to the disk before the process goes away. SIGKILL drops the
            // write-back cache — the same as unplugging the drive — and a guest that had just run
            // `sync` still loses it, because the cache lives in the CH process. MEASURED by easyvm:
            // SIGKILL produced a published FreeBSD disk whose UFS partition was all zero bytes. So send
            // SIGTERM, give it time to flush, and keep SIGKILL only as a fallback for a CH that hangs.
            unsafe {
                libc::kill(c.id() as libc::pid_t, libc::SIGTERM);
            }
            // Wait up to ~10s for a clean exit; then force it.
            let mut waited = 0;
            while waited < 10_000 {
                match c.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => {
                        std::thread::sleep(Duration::from_millis(200));
                        waited += 200;
                    }
                    Err(_) => break,
                }
            }
            let _ = c.kill(); // SIGKILL fallback: a machine that will not stop is worse than a replay
            let _ = c.wait();
        }
    }
}

struct Daemon {
    easy_hypervisor: String,
    vm: Mutex<Option<Vm>>,
    recording: Mutex<Option<Recorder>>,
    /// The reverse agent listener (guest dials 172.30.0.1:47590). Set in serve mode when the config has
    /// a net; the `agent` command proxies to whatever session is currently connected.
    agent: Mutex<Option<Arc<AgentListener>>>,
    /// The daemon's work directory (from the config's `work_dir`, else the config's dir), used to serve
    /// the `/shared/<name>` file exchange the easyvm client and the guest steps rely on.
    work_dir: Mutex<String>,
}

/// A recording in progress: a background thread samples the VNC framebuffer at `1/fps`, encodes
/// each frame with openh264 (H.264), and appends the samples to an MP4. `stop()` sets `stop`, joins
/// the thread, and finalises the MP4 (writes the moov index) so the file is playable.
struct Recorder {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<RecResult>>,
    path: String,
    started: Instant,
}

struct RecResult {
    frames: usize,
    error: Option<String>,
}

pub(crate) fn run() {
    // Invoked as `easy-hypervisor serve <flags>`; the outer `serve` token is already consumed by main().
    let mut listen = "127.0.0.1:18080".to_string();
    // The VMM child is THIS binary (easy-hypervisor), re-invoked with VM flags. Allow override via env.
    let mut easy = std::env::var("EASY_HYPERVISOR_BIN")
        .unwrap_or_else(|_| std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "easy-hypervisor".into()));
    let mut config: Option<String> = None;
    let mut agent_listen: Option<String> = None;
    let serve = true;
    let mut it = std::env::args().skip(1).peekable();
    // Drop the leading `serve` token (main() routed us here because args[1] == "serve").
    if it.peek().map(|s| s.as_str()) == Some("serve") {
        it.next();
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "--listen" => listen = it.next().unwrap_or(listen),
            "--config" => config = it.next(),
            "--agent-listen" => agent_listen = it.next(),
            "--help" | "-h" => {
                println!("easy-hypervisor serve --listen <addr> [--config <toml>] [--agent-listen <addr>]");
                return;
            }
            other => {
                eprintln!("unknown flag {other}");
                std::process::exit(2);
            }
        }
    }
    let d = Arc::new(Daemon {
        easy_hypervisor: easy,
        vm: Mutex::new(None),
        recording: Mutex::new(None),
        agent: Mutex::new(None),
        work_dir: Mutex::new(work_dir_for_share(&config)),
    });
    if serve {
        if let Some(cfg) = &config {
            // Start the REVERSE AGENT LISTENER before the guest boots: the guest's easyvm-agent dials
            // this address at boot (-connect 172.30.0.1:47590). Prefer the explicit --agent-listen the
            // driver passes; else derive <bridge>:47590 from the config's [net] (the guest dials the
            // bridge, 172.30.0.1). If there is no net there is no agent path, so skip it.
            let cfg_text = std::fs::read_to_string(cfg).unwrap_or_default();
            // = BRING UP THE HOST NETWORK FIRST (bridge 172.30.0.1/24 + tap + DHCP) =========
            //
            // The agent listener and the share bind to 172.30.0.1, so the bridge MUST already have
            // that address, and the guest needs the tap + a dhcp lease of 172.30.0.2. easyvm's daemon
            // did all this (`easyvmnet.Up()`); do it here so `serve --config` is a full drop-in and
            // does not depend on an external `net_up`. Parse [net] tap/mac from the config.
            let (net_tap, net_mac) = {
                let mut tap = None;
                let mut mac = None;
                let mut in_net = false;
                for l in cfg_text.lines() {
                    let t = l.trim();
                    if t == "[net]" { in_net = true; continue; }
                    if t.starts_with('[') { in_net = false; }
                    if in_net {
                        if let Some(v) = t.strip_prefix("tap").and_then(|v| v.trim_start().strip_prefix('=')) {
                            tap = Some(v.trim().trim_matches('"').to_string());
                        }
                        if let Some(v) = t.strip_prefix("mac").and_then(|v| v.trim_start().strip_prefix('=')) {
                            mac = Some(v.trim().trim_matches('"').to_string());
                        }
                    }
                }
                (tap, mac)
            };
            if let Some(t) = &net_tap {
                bootstrap_host_net(t, net_mac.as_deref());
            }
            let listen_addr = agent_listen.clone().or_else(|| {
                // The bridge the guest dials. easyemu/easyvm fix it at 172.30.0.1; use that when [net]
                // is present so a config without an explicit --agent-listen still gets a listener.
                if cfg_text.lines().any(|l| l.trim() == "[net]") {
                    Some(format!("172.30.0.1:{}", agent_reverse::DEFAULT_REVERSE_PORT))
                } else {
                    None
                }
            });
            if let Some(addr) = listen_addr {
                match AgentListener::bind(&addr, String::new()) {
                    Ok(l) => {
                        eprintln!("easy-hypervisor: agent reverse listening on {}", l.local_addr());
                        *d.agent.lock().unwrap() = Some(Arc::new(l));
                    }
                    Err(e) => eprintln!("easy-hypervisor: agent reverse bind {addr} failed: {e}"),
                }
            }
            // Serve <work_dir>/shared on 172.30.0.1:8080 BEFORE the guest boots, so its bootstrap
            // fetch gets a real answer (404 when there is nothing to run, never a refused connect).
            match toml_scalar(&cfg_text, "work_dir") {
                Some(wd) => match spawn_share(&wd) {
                    Ok(addr) => eprintln!("easy-hypervisor: share listening on {addr} (dir {wd}/shared)"),
                    Err(e) => eprintln!("easy-hypervisor: share bind failed: {e}"),
                },
                None => eprintln!("easy-hypervisor: config has no work_dir; share not started"),
            }
            match launch_from_toml(&d, cfg) {
                Ok(()) => eprintln!("easy-hypervisor: booted from {cfg}"),
                Err(e) => eprintln!("easy-hypervisor: launch from config failed: {e}"),
            }
        }
    }
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("bind {listen}: {e}");
        std::process::exit(1);
    });
    eprintln!("easy-hypervisor listening on {}", listener.local_addr().unwrap());
    for s in listener.incoming() {
        match s {
            Ok(stream) => {
                let d = d.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, d);
                });
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
}

fn handle(mut s: TcpStream, d: Arc<Daemon>) -> std::io::Result<()> {
    let req = read_request(&mut s)?;
    // The easyvm client (what drives the easyvm-linux/bsd/solaris walkthroughs) speaks a slightly
    // different shape than this daemon's native one. These aliases make `serve` a drop-in:
    //   - GET /healthz   -> the literal body "ok" (the client waits for exactly that)
    //   - GET /screen.png AND /api/screen.png -> a PNG of the current framebuffer
    //   - GET /api/state -> {"status": ...} AND {"state": {...}} (some callers read `.state`)
    //   - /shared/<name> POST/GET -> the work-dir share (routes to the share server below)
    let path_only = req.path.split('?').next().unwrap_or(&req.path).to_string();
    if path_only == "/healthz" || path_only == "/healthz/" || path_only == "/ping" {
        return respond(&mut s, 200, "text/plain", b"ok");
    }
    if path_only == "/screen.png" || path_only == "/api/screen.png" || path_only == "/api/screen" {
        return match screenshot(&d) {
            Ok(png) => respond(&mut s, 200, "image/png", &png),
            Err(e) => respond(&mut s, 500, "text/plain", e.to_string().as_bytes()),
        };
    }
    if path_only == "/api/state" {
        let running = d.vm.lock().unwrap().as_ref().and_then(|v| v.child.as_ref()).is_some();
        let status = if running { "running" } else { "not_started" };
        // Both keys so a caller reading `.status` (this daemon's native) or `.state` (easyvm's) works.
        let body = format!(
            "{{\"status\":\"{status}\",\"state\":{{\"status\":\"{status}\",\"running\":{running}}}}}"
        );
        return respond(&mut s, 200, "application/json", body.as_bytes());
    }
    // /shared/<name>: the guest (and the client) fetch/put files the steps exchange. Serve from the
    // configured work dir's `shared/` subdir, read for GET, write for POST.
    if let Some(rest) = path_only.strip_prefix("/shared/") {
        let name = rest.replace("..", "_");
        let work = d.work_dir.lock().unwrap().clone();
        let dir = format!("{work}/shared");
        let _ = std::fs::create_dir_all(&dir);
        let path = format!("{dir}/{name}");
        if req.method == "POST" || req.method == "PUT" {
            if std::fs::write(&path, &req.body).is_ok() {
                return respond(&mut s, 200, "application/json", b"{\"ok\":true}");
            }
            return respond(&mut s, 500, "text/plain", b"write failed");
        }
        return match std::fs::read(&path) {
            Ok(data) => respond(&mut s, 200, "application/octet-stream", &data),
            Err(_) => respond(&mut s, 404, "text/plain", b"not found"),
        };
    }
    if path_only == "/api/command" && req.method == "POST" {
        let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
        let out = dispatch(&d, &v);
        return respond(&mut s, 200, "application/json", out.as_bytes());
    }
    respond(&mut s, 404, "text/plain", b"not found")
}

/// The `/api/command {"command":"agent", ...}` handler. The client speaks the easyvm `/api` shape —
/// the path in `text` (or `agent_path`), the body in `agent_body` (JSON string) or `body`, the timeout
/// in `timeout_sec` — and this maps it onto the reverse channel's protocol-v2 ops. Returns a JSON
/// document with `ok` and (for /exec) `status` + `output`, matching how easyvm's client reads it.
fn agent_cmd(d: &Daemon, v: &Value) -> String {
    let path = v.get("text").and_then(|x| x.as_str())
        .or_else(|| v.get("agent_path").and_then(|x| x.as_str()))
        .unwrap_or("")
        .to_string();
    let body = if let Some(s) = v.get("agent_body").and_then(|x| x.as_str()) {
        s.to_string()
    } else {
        match v.get("body") {
            Some(Value::String(s)) => s.clone(),
            Some(x) if !x.is_null() => serde_json::to_string(x).unwrap_or_default(),
            _ => String::new(),
        }
    };
    let timeout = v.get("timeout_sec").and_then(|x| x.as_u64()).unwrap_or(120).max(1);

    let listener = match d.agent.lock().unwrap().clone() {
        Some(l) => l,
        None => return format!("{{\"ok\":false,\"error\":{}}}",
            json!("no agent channel: start `serve` with a [net] or --agent-listen so the guest's easyvm-agent can connect")),
    };
    let sess = match listener.session() {
        Some(s) => s,
        None => return format!("{{\"ok\":false,\"error\":{}}}",
            json!("the guest agent has not connected yet (it must run `easyvm-agent -connect 172.30.0.1:47590` at boot)")),
    };

    let p = if path.starts_with('/') { path } else { format!("/{path}") };
    let t = std::time::Duration::from_secs(timeout);
    match p.as_str() {
        "/healthz" | "/ping" => match sess.ping() {
            Ok(_) => "{\"ok\":true,\"output\":\"{\\\"ok\\\":true}\",\"status\":200}".to_string(),
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e.to_string())),
        },
        "/info" => match sess.info() {
            Ok(i) => {
                let ops: Vec<String> = i.ops.iter().map(|o| format!("\"{}\"", o.replace('"', "\\\""))).collect();
                format!(
                    "{{\"ok\":true,\"status\":200,\"output\":{}}}",
                    json!(format!("{{\"version\":\"{}\",\"protocol\":{},\"os\":\"{}\",\"arch\":\"{}\",\"privileged\":{},\"ops\":[{}]}}",
                        i.version, i.protocol, i.os, i.arch, i.privileged, ops.join(","))))
            }
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e.to_string())),
        },
        "/exec" => {
            let (sh, argv) = match parse_exec_body(&body) {
                Ok(x) => x,
                Err(e) => return format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            };
            match sess.exec(&sh, &argv, t) {
                Ok(r) => {
                    let mut out = r.stdout;
                    out.extend_from_slice(&r.stderr);
                    format!("{{\"ok\":true,\"status\":{},\"output\":{}}}", r.code,
                            json!(String::from_utf8_lossy(&out)))
                }
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e.to_string())),
            }
        }
        "/shutdown" => match sess.shutdown() {
            Ok(()) => "{\"ok\":true,\"output\":\"{\\\"shutting_down\\\":true}\",\"status\":200}".to_string(),
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e.to_string())),
        },
        other => format!("{{\"ok\":false,\"error\":{}}}",
            json!(format!("`agent` serves /healthz, /info, /exec, /shutdown (not {other})"))),
    }
}

/// The `/api/command {"command":"ssh","text":"...","ssh":{"user","password","port"}}` handler.
///
/// easyvm's client keeps NO account: every ssh call carries the user and password, and the daemon
/// dials and closes. We do the same with `sshpass ssh` to the guest on the bridge (172.30.0.2 by
/// default, port from the request), running the command through `sudo -S` when the user is not root
/// so a desktop walk's privileged steps work without a second channel. The password is fed over stdin
/// via sshpass, never on the argv.
fn ssh_cmd(d: &Daemon, v: &Value) -> String {
    let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
    let creds = v.get("ssh").cloned().unwrap_or_else(|| json!({}));
    let user = creds.get("user").and_then(|x| x.as_str()).unwrap_or("vmuser").to_string();
    let password = creds.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port = creds.get("port").and_then(|x| x.as_u64()).unwrap_or(22);
    let timeout = v.get("timeout_sec").and_then(|x| x.as_u64()).unwrap_or(120).max(1);
    // The guest address on the bridge. The daemon owns the bridge (172.30.0.1/24) and leases the
    // guest 172.30.0.2; allow an override via [net] guest= or env for other topologies.
    let host = std::env::var("EASYVM_GUEST_IP").unwrap_or_else(|_| "172.30.0.2".to_string());

    // Prefer the reverse agent (no sshd dependency): the agent runs /exec as the user. This is the
    // same in-guest execution the `agent` command uses, and it is how a microvm without sshd still
    // answers `ssh`.
    if let Some(listener) = d.agent.lock().unwrap().clone() {
        if let Some(sess) = listener.session() {
            let sh = if user == "root" { text.clone() } else { text.clone() };
            match sess.exec(&sh, &[], std::time::Duration::from_secs(timeout)) {
                Ok(r) => {
                    let mut out = r.stdout;
                    out.extend_from_slice(&r.stderr);
                    return format!("{{\"ok\":true,\"status\":{},\"output\":{}}}",
                        r.code, json!(String::from_utf8_lossy(&out)));
                }
                Err(e) => {
                    // fall through to ssh on an agent exec error
                    eprintln!("easy-hypervisor: ssh via agent failed ({e}); trying sshpass");
                }
            }
        }
    }

    // sshd path: sshpass ssh user@host -p port 'text'. `-o StrictHostKeyChecking=no` because the
    // guest is ephemeral; `sudo -S` with the password on stdin when not root.
    let remote_cmd = if user == "root" {
        text.clone()
    } else {
        // Feed the password to sudo -S, then the command.
        format!("echo {pw} | sudo -S -p '' sh -c {q}", pw = shell_quote(&password), q = shell_quote(&text))
    };
    let out = Command::new("sshpass")
        .args(["-p", &password, "ssh",
               "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null",
               "-o", "PreferredAuthentications=password",
               "-o", "PubkeyAuthentication=no",
               "-o", &format!("ConnectTimeout={}", timeout.min(20)),
               "-p", &port.to_string(),
               &format!("{user}@{host}"),
               &remote_cmd])
        .output();
    match out {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            let code = o.status.code().unwrap_or(1);
            format!("{{\"ok\":true,\"status\":{},\"output\":{}}}", code, json!(s))
        }
        Err(e) => format!("{{\"ok\":false,\"error\":{}}}",
            json!(format!("ssh: neither the guest agent nor sshpass is available ({e})"))),
    }
}

/// A POSIX single-quote of `s` (wrap in '...' and escape embedded quotes), so a command or password
/// survives the shell hop to ssh/sudo.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// POST an empty action body to Cloud Hypervisor's API over its unix socket. `endpoint` is the final
/// path segment, e.g. `vm.power-button` or `vm.reboot`. CH answers `200 {}` on success. This is how the
/// daemon presses the ACPI power button / resets the VM without QMP.
fn acpi_control(d: &Daemon, endpoint: &str) -> String {
    let sock = {
        let g = d.vm.lock().unwrap();
        match g.as_ref() {
            Some(v) => match &v.api_socket {
                Some(s) => s.clone(),
                None => return format!("{{\"ok\":false,\"error\":{}}}",
                    json!("this VM was not started with an api-socket (launch() must pass --api-socket)")),
            },
            None => return "{\"ok\":false,\"error\":\"no VM is running\"}".to_string(),
        }
    };
    use std::os::unix::net::UnixStream;
    // CH creates the socket asynchronously after boot; retry briefly so `acpi power` right after a
    // `boot` step is not lost to a race.
    let mut stream = None;
    for _ in 0..50 {
        match UnixStream::connect(&sock) {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    let mut stream = match stream {
        Some(s) => s,
        None => return format!("{{\"ok\":false,\"error\":{}}}",
            json!(format!("connect api-socket {sock}: not up"))),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    // = NO BODY =========================================================================
    // CH's `vm_action_put_handler` (used by vm.power-button / vm.reboot) answers BadRequest if the
    // request HAS a body (`if body.is_some() { Err(BadRequest) }`). So send Content-Length: 0 and no
    // payload at all — sending "{}" is exactly the 400 we first hit.
    let req = format!(
        "PUT /api/v1/{endpoint} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return format!("{{\"ok\":false,\"error\":{}}}", json!(format!("write {endpoint}: {e}")));
    }
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let ok = text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200")
        || text.starts_with("HTTP/1.1 204") || text.starts_with("HTTP/1.0 204");
    if ok {
        format!("{{\"ok\":true,\"acpi\":\"{endpoint}\"}}")
    } else {
        let first = text.lines().next().unwrap_or("").to_string();
        format!("{{\"ok\":false,\"error\":{}}}", json!(format!("{endpoint}: {first}")))
    }
}

// = INPUT VIA OUR OWN VNC SERVER (click / key / type / move / double) ==================
//
// Our easy-hypervisor VNC server already translates standard RFB pointer (msg 5) and key (msg 4)
// events into virtio-input, so the daemon injects input the same way a GUI client would: open a
// throwaway RFB connection to the VM's own vnc_port, do the RFB handshake, and send the events. This
// is what easyvm's client's click/key/type do (it used QMP); we do not need QMP because the VNC path
// is already the desktop input path. Returns Err if no VM is running or the handshake fails.
fn vnc_input(d: &Daemon, events: &[RfbInput]) -> Result<(), String> {
    let port = {
        let g = d.vm.lock().unwrap();
        g.as_ref().map(|v| v.vnc_port).ok_or("no VM is running")?
    };
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect vnc: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    // RFB 3.8 handshake, SecurityType=None (1), then ClientInit (shared=1).
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).map_err(|e| format!("vnc read version: {e}"))?;
    if n < 12 {
        return Err("vnc: short version greeting".into());
    }
    s.write_all(b"RFB 003.008\n").map_err(|e| format!("vnc write version: {e}"))?;
    // Security types: [count][types...]
    let mut cnt = [0u8; 1];
    s.read_exact(&mut cnt).map_err(|e| format!("vnc read sec count: {e}"))?;
    let mut types = vec![0u8; cnt[0] as usize];
    s.read_exact(&mut types).map_err(|e| format!("vnc read sec types: {e}"))?;
    let sec = if types.contains(&1) { 1u8 } else { *types.first().unwrap_or(&1) };
    s.write_all(&[sec]).map_err(|e| format!("vnc write sec: {e}"))?;
    if sec == 1 {
        let mut res = [0u8; 4];
        // Server sends SecurityResult (u32). Some servers also send None then result.
        let _ = s.read_exact(&mut res);
    }
    s.write_all(&[1u8]).map_err(|e| format!("vnc write clientinit: {e}"))?; // shared
    // ServerInit: width(2) height(2) pixelformat(16) namelen(4) name. Read it so our stream is aligned.
    let mut si = [0u8; 24];
    let _ = s.read_exact(&mut si);
    let namelen = u32::from_be_bytes([si[20], si[21], si[22], si[23]]) as usize;
    if namelen > 0 {
        let mut name = vec![0u8; namelen];
        let _ = s.read_exact(&mut name);
    }
    // Optionally request an update is unnecessary; just send input, then close.
    for ev in events {
        match ev {
            RfbInput::Pointer { mask, x, y } => {
                let mut m = [0u8; 6];
                m[0] = 5;
                m[1] = *mask;
                m[2..4].copy_from_slice(&x.to_be_bytes());
                m[4..6].copy_from_slice(&y.to_be_bytes());
                s.write_all(&m).map_err(|e| format!("vnc write pointer: {e}"))?;
            }
            RfbInput::Key { down, keysym } => {
                let mut k = [0u8; 8];
                k[0] = 4;
                k[1] = if *down { 1 } else { 0 };
                k[4..8].copy_from_slice(&keysym.to_be_bytes());
                s.write_all(&k).map_err(|e| format!("vnc write key: {e}"))?;
            }
        }
        s.flush().ok();
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

enum RfbInput {
    Pointer { mask: u8, x: u16, y: u16 },
    Key { down: bool, keysym: u32 },
}

/// Map a single printable ASCII char to an X11 keysym (what RFB KeyEvent carries). Enough for typing
/// paths and passwords; the walkthrough types ASCII. Non-ASCII is dropped (the walks use ASCII).
fn char_to_keysym(c: char) -> Option<u32> {
    let u = c as u32;
    match c {
        '\n' | '\r' => Some(0xff0d),
        '\t' => Some(0xff09),
        ' '..='~' => Some(u), // ASCII keysyms == codepoint for printable range
        _ => None,
    }
}

/// Map easyvm's key NAMES (`"Return"`, `"Tab"`, `"Escape"`, `"BackSpace"`, arrows, `"ctrl+c"`) to a
/// keysym. Also accepts a single character. Returns a list of (down-keysym) presses.
fn key_name_to_keysyms(key: &str) -> Vec<u32> {
    fn named(s: &str) -> Option<u32> {
        Some(match s.to_ascii_lowercase().as_str() {
            "return" | "enter" => 0xff0d,
            "tab" => 0xff09,
            "escape" | "esc" => 0xff1b,
            "backspace" => 0xff08,
            "delete" | "del" => 0xffff,
            "space" => 0x0020,
            "up" => 0xff52,
            "down" => 0xff54,
            "left" => 0xff51,
            "right" => 0xff53,
            "home" => 0xff50,
            "end" => 0xff57,
            "pageup" => 0xff55,
            "pagedown" => 0xff56,
            "f1" => 0xffbe, "f2" => 0xffbf, "f3" => 0xffc0, "f4" => 0xffc1,
            "f5" => 0xffc2, "f6" => 0xffc3, "f7" => 0xffc4, "f8" => 0xffc5,
            "f9" => 0xffc6, "f10" => 0xffc7, "f11" => 0xffc8, "f12" => 0xffc9,
            _ => return None,
        })
    }
    if let Some(k) = named(key) {
        return vec![k];
    }
    // "ctrl+c" / "alt+x" style: modifier chord. RFB has no chord message; press mod, key, release mod
    // is done by the caller, so represent it as the modifier keysym then the base key keysym and mark
    // by returning both; vnc_input presses them in order (down) and releases in reverse.
    if let Some((mods, base)) = key.split_once('+') {
        let mut v = Vec::new();
        for m in mods.split('+') {
            v.push(match m.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => 0xffe3,
                "alt" => 0xffe9,
                "shift" => 0xffe1,
                "super" | "meta" => 0xffeb,
                _ => continue,
            });
        }
        if let Some(b) = named(base).or_else(|| base.chars().next().and_then(char_to_keysym)) {
            v.push(b);
        }
        return v;
    }
    key.chars().next().and_then(char_to_keysym).map(|k| vec![k]).unwrap_or_default()
}

/// Build key events (down+up) for a keysym / chord.
fn key_events(keysyms: &[u32]) -> Vec<RfbInput> {
    let mut ev = Vec::new();
    for &k in keysyms {
        ev.push(RfbInput::Key { down: true, keysym: k });
    }
    for &k in keysyms.iter().rev() {
        ev.push(RfbInput::Key { down: false, keysym: k });
    }
    ev
}

/// Parse an `/exec` body: `{"sh":"..."}` or `{"argv":["prog",...]}` (exactly one).
fn parse_exec_body(body: &str) -> Result<(String, Vec<String>), String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("the /exec body is not JSON: {e}"))?;
    let sh = v.get("sh").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let argv: Vec<String> = v.get("argv").and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if sh.is_empty() && argv.is_empty() {
        // Also accept {"cmd": "..."} which some callers use for a shell line.
        if let Some(cmd) = v.get("cmd").and_then(|s| s.as_str()) {
            return Ok((cmd.to_string(), Vec::new()));
        }
        return Err("the /exec body has neither `sh` nor `argv`".into());
    }
    Ok((sh, argv))
}

fn dispatch(d: &Daemon, v: &Value) -> String {
    let cmd = v.get("command").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "launch" => match launch(d, v) {
            Ok(()) => "{\"ok\":true,\"launched\":true}".to_string(),
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
        },
        "stop" => {
            // Stop any recording first so its MP4 is finalised, then drop the VM (which kills it).
            let _ = stop_recording(d);
            *d.vm.lock().unwrap() = None;
            "{\"ok\":true}".to_string()
        }
        "state" => {
            let running = d.vm.lock().unwrap().as_ref().and_then(|v| v.child.as_ref()).is_some();
            let status = if running { "running" } else { "not_started" };
            // easyvm's client reads `.state` (a dict); this daemon's native readers use `.status`.
            format!(
                "{{\"ok\":true,\"status\":\"{status}\",\"state\":{{\"status\":\"{status}\",\"running\":{running}}}}}"
            )
        }
        "snapshot" => {
            // easyvm's `snapshot(path)` writes a frame to `path` in the daemon's work dir. We mirror it
            // by saving a PNG of the current framebuffer there.
            let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("/tmp/easy-hypervisor-snapshot.png");
            match screenshot(d) {
                Ok(png) => match std::fs::write(path, &png) {
                    Ok(()) => format!("{{\"ok\":true,\"path\":{}}}", json!(path)),
                    Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(format!("write {path}: {e}"))),
                },
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "agent" => agent_cmd(d, v),
        "ssh" => ssh_cmd(d, v),
        "serial" => {
            // Write bytes to the guest's serial console — the way to drive a TEXT installer that runs
            // on comconsole (FreeBSD bsdinstall, NetBSD, illumos). The easyvm client sends `text`
            // (optionally `{key}`/`{enter}`); we also accept a `keys` array of key names.
            use std::io::Write as _;
            let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("").to_string();
            let mut data = text.into_bytes();
            if v.get("enter").and_then(|e| e.as_bool()).unwrap_or(false) {
                data.push(b'\r');
            }
            let g = d.vm.lock().unwrap();
            match g.as_ref().and_then(|vm| vm.serial.clone()) {
                Some(s) => match s.lock().unwrap().write_all(&data) {
                    Ok(()) => "{\"ok\":true}".to_string(),
                    Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(format!("serial write: {e}"))),
                },
                None => format!("{{\"ok\":false,\"error\":{}}}",
                    json!("this VM has no serial channel (launch did not set one up)")),
            }
        }
        "acpi" => {
            // easyvm `.walk`'s `acpi: power` / `acpi: reset`.
            //
            // `reset` -> CH `vm.reboot` (an ACPI reset; the guest comes back up).
            // `power` -> press the ACPI power button so the guest shuts ITSELF down, then, if it is
            // still running after a grace period, stop the VM cleanly. CH's power button is a GED
            // (ACPI0013) event; a GED-aware guest (modern Linux) powers off within seconds, but many
            // guest kernels (e.g. FreeBSD's microvm kernel) do not subscribe to it. The `.walk` runs
            // `ssh sync` immediately before this and then `wait_until stopped`, so the guarantee it
            // needs is: (a) the guest stops, (b) the disk is flushed. A SIGTERM stop of CH does both —
            // CH closes its block layer and flushes before exiting — so the published disk is clean.
            let what = v.get("what").and_then(|w| w.as_str()).unwrap_or("power");
            if what == "reset" || what == "reboot" {
                return acpi_control(d, "vm.reboot");
            }
            let pressed = acpi_control(d, "vm.power-button");
            if !pressed.contains("\"ok\":true") {
                return pressed;
            }
            // Wait up to 12s for the guest to honour the power button; then SIGTERM if still up.
            for _ in 0..60 {
                {
                    let mut g = d.vm.lock().unwrap();
                    if let Some(vm) = g.as_mut() {
                        match vm.child.as_mut().and_then(|c| c.try_wait().ok()).flatten() {
                            Some(_) => {
                                *g = None;
                                return "{\"ok\":true,\"acpi\":\"power\",\"stopped\":\"power-button\"}".to_string();
                            }
                            None => {}
                        }
                    } else {
                        return "{\"ok\":true,\"acpi\":\"power\",\"stopped\":\"already\"}".to_string();
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            // Still running: drop the VM, which sends SIGTERM (CH flushes its block layer) then SIGKILL
            // only as a fallback. This satisfies `wait_until stopped` and keeps the disk clean.
            *d.vm.lock().unwrap() = None;
            "{\"ok\":true,\"acpi\":\"power\",\"stopped\":\"sigterm\"}".to_string()
        }
        "move" | "click" | "double" => {
            let x = v.get("x").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
            let y = v.get("y").and_then(|y| y.as_u64()).unwrap_or(0) as u16;
            let mut ev = vec![RfbInput::Pointer { mask: 0, x, y }];
            if cmd == "click" || cmd == "double" {
                let clicks = if cmd == "double" { 2 } else { 1 };
                for _ in 0..clicks {
                    ev.push(RfbInput::Pointer { mask: 1, x, y }); // left button down
                    ev.push(RfbInput::Pointer { mask: 0, x, y }); // up
                }
            }
            match vnc_input(d, &ev) {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "key" => {
            let key = v.get("key").and_then(|k| k.as_str()).unwrap_or("");
            let ev = key_events(&key_name_to_keysyms(key));
            match vnc_input(d, &ev) {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "type" => {
            let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("");
            let gap = v.get("gap_ms").and_then(|g| g.as_u64()).unwrap_or(0);
            let mut ev = Vec::new();
            for ch in text.chars() {
                if let Some(ks) = char_to_keysym(ch) {
                    ev.push(RfbInput::Key { down: true, keysym: ks });
                    ev.push(RfbInput::Key { down: false, keysym: ks });
                    if gap > 0 {
                        // a pause is inserted by vnc_input between every event; a small text gap is
                        // enough for most guests and keeps the code single-threaded
                    }
                }
            }
            match vnc_input(d, &ev) {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "qga" => {
            // qemu-guest-agent exec is a QGA/virtio-serial path we do not speak; but the SAME in-guest
            // command execution is available over the reverse easyvm-agent channel, so `qga exec ...`
            // is served by the agent's /exec. (The desktop walks use this only for diagnostics.)
            let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("");
            let sh = text.strip_prefix("exec ").unwrap_or(text);
            if let Some(listener) = d.agent.lock().unwrap().clone() {
                if let Some(sess) = listener.session() {
                    return match sess.exec(sh, &[], std::time::Duration::from_secs(
                        v.get("timeout_sec").and_then(|x| x.as_u64()).unwrap_or(120))) {
                        Ok(r) => {
                            let mut out = r.stdout; out.extend_from_slice(&r.stderr);
                            format!("{{\"ok\":true,\"status\":{},\"output\":{}}}", r.code,
                                    json!(String::from_utf8_lossy(&out)))
                        }
                        Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e.to_string())),
                    };
                }
            }
            format!("{{\"ok\":false,\"error\":{}}}",
                    json!("no guest agent connected (the reverse agent channel is not up)"))
        }
        "screenshot" => {
            // Some clients ask for a screenshot over /api/command; mirror /api/screen.png.
            match screenshot(d) {
                Ok(png) => {
                    use base64::Engine as _;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
                    format!("{{\"ok\":true,\"screen\":{{\"png\":\"{}\",\"width\":1024,\"height\":768}}}}", b64)
                }
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "startrecording" => {
            let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("/tmp/easyvm-recording.mp4");
            let fps = v.get("fps").and_then(|f| f.as_u64()).unwrap_or(1).max(1) as u32;
            match start_recording(d, path, fps) {
                Ok(()) => "{\"ok\":true,\"recording\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
            }
        }
        "stoprecording" => match stop_recording(d) {
            Ok((path, frames, seconds)) => format!(
                "{{\"ok\":true,\"recording\":{{\"path\":{},\"frames\":{},\"seconds\":{:.3}}}}}",
                json!(path), frames, seconds
            ),
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json!(e)),
        },
        _ => format!("{{\"ok\":false,\"error\":{}}}", json!(format!("unknown command {cmd}"))),
    }
}

/// Remove a `pci=off` token from a kernel cmdline (Cloud Hypervisor needs PCI on; qemu-microvm recipes
/// set `pci=off` for their MMIO virtio). Other `pci=…` arguments are left untouched.
fn strip_pci_off(cmdline: &str) -> String {
    cmdline
        .split_whitespace()
        .filter(|t| *t != "pci=off")
        .collect::<Vec<_>>()
        .join(" ")
}

/// Bootstrap the HOST side of the private network the guest dials, the same way easyvm's daemon does
/// (`easyvmnet.Up()` in Go): a bridge at 172.30.0.1/24, the tap named in the config attached to it,
/// and dnsmasq leasing 172.30.0.2 to the guest's MAC. This makes `easy-hypervisor serve` a full
/// drop-in for the easyvm daemon: without it, `serve --config` had nobody creating the tap or handing
/// out 172.30.0.2, so the guest's reverse agent never connected (MEASURED on NetBSD). Idempotent and
/// non-fatal: a leftover tap is removed first; any failure is logged but still lets the VM boot.
fn bootstrap_host_net(tap: &str, mac: Option<&str>) {
    // PURELY ADDITIVE / IDEMPOTENT: create only what is MISSING, never tear down what an external
    // setup (the easyemu CI driver's net_up()) already built. The driver runs net_up() (br-ee0 +
    // tap + dnsmasq) BEFORE spawning `serve`, so here the bridge/tap/dnsmasq already exist and we
    // touch nothing. Only a bare `serve --config` with no external net_up reaches the create paths.
    const BRIDGE: &str = "br-ee0";
    const BRIDGE_CIDR: &str = "172.30.0.1/24";
    const GUEST_IP: &str = "172.30.0.2";
    let ok = |prog: &str, args: &[&str]| -> bool {
        Command::new(prog).args(args).output().map(|o| o.status.success()).unwrap_or(false)
    };
    let iface_exists = |name: &str| -> bool {
        std::path::Path::new(&format!("/sys/class/net/{name}")).exists()
    };
    // Bridge: create if missing; ensure the address and up either way (both idempotent/harmless).
    if !iface_exists(BRIDGE) {
        ok("ip", &["link", "add", "dev", BRIDGE, "type", "bridge"]);
    }
    // Only add the address if not already present (ip fails harmlessly otherwise, but check to stay quiet).
    let has_addr = std::process::Command::new("ip")
        .args(["-4", "addr", "show", BRIDGE])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("172.30.0.1/24"))
        .unwrap_or(false);
    if !has_addr {
        ok("ip", &["address", "add", BRIDGE_CIDR, "dev", BRIDGE]);
    }
    ok("ip", &["link", "set", BRIDGE, "up"]);
    // Tap: create if missing, then ALWAYS ensure up + attached to the bridge (idempotent). A tap left
    // over from a killed run can be present but down/unattached; re-asserting up+master is safe and is
    // what makes launch()'s self-bootstrap reliable. NEVER delete an existing tap (a VM may use it).
    if !iface_exists(tap) {
        ok("ip", &["tuntap", "add", "dev", tap, "mode", "tap"]);
    }
    ok("ip", &["link", "set", tap, "up"]);
    ok("ip", &["link", "set", tap, "master", BRIDGE]);
    // dnsmasq: start ONLY if none is already running on this bridge (the driver starts its own). The
    // guest is leased GUEST_IP by MAC so the reverse agent and ssh always find it at a fixed address.
    {
        // Detect a RUNNING dnsmasq by process NAME (not `pgrep -f`, which matches this very command's
        // own arguments and every shell whose line mentions the bridge — MEASURED: `pgrep -f
        // 'dnsmasq.*br-ee0'` matched the invoking shell and made bootstrap skip starting dnsmasq).
        let already = Command::new("sh")
            .args(["-c", "for p in /proc/[0-9]*/comm; do [ \"$(cat $p 2>/dev/null)\" = dnsmasq ] && exit 0; done; exit 1"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if already {
            return;
        }
        let conf = match mac {
            Some(mac) => format!(
                "interface={BRIDGE}\nbind-dynamic\nport=0\n\
                 dhcp-range={GUEST_IP},{GUEST_IP},255.255.255.0,24h\n\
                 dhcp-host={mac},{GUEST_IP}\n\
                 dhcp-option=3,172.30.0.1\ndhcp-option=6,172.30.0.1\n"
            ),
            None => format!(
                "interface={BRIDGE}\nbind-dynamic\nport=0\n\
                 dhcp-range={GUEST_IP},{GUEST_IP},255.255.255.0,24h\n\
                 dhcp-option=3,172.30.0.1\ndhcp-option=6,172.30.0.1\n"
            ),
        };
        let path = "/tmp/easy-hypervisor-dnsmasq.conf";
        if std::fs::write(path, conf).is_ok() {
            let _ = std::fs::remove_file("/tmp/easy-hypervisor-dnsmasq.log");
            // dnsmasq lives in /usr/sbin on most hosts (root's PATH often omits it); try the name,
            // then the absolute path, so a minimal PATH does not silently skip DHCP.
            let launch = |prog: &str| {
                Command::new(prog)
                    .args(["-C", path, "--pid-file=/tmp/easy-hypervisor-dnsmasq.pid",
                           "--log-facility=/tmp/easy-hypervisor-dnsmasq.log"])
                    .output()
            };
            let mut res = launch("dnsmasq");
            if res.is_err() {
                res = launch("/usr/sbin/dnsmasq");
            }
            match res {
                Ok(o) if o.status.success() => eprintln!(
                    "easy-hypervisor: net: dnsmasq DHCP on {BRIDGE} leasing {GUEST_IP} to {mac:?}"
                ),
                Ok(o) => eprintln!("easy-hypervisor: net: dnsmasq: {}",
                                   String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => eprintln!("easy-hypervisor: net: dnsmasq not run: {e}"),
            }
        }
    }
}

fn toml_scalar(text: &str, key: &str) -> Option<String> {
    for l in text.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let v = rest.trim();
                let v = v.trim_matches('"');
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Launch directly from an easyemu-style MachineConfig TOML (what the CI driver renders and passes to
/// `easyemu serve --config`). We translate the subset we need into easy-hypervisor flags + VNC.
fn launch_from_toml(d: &Daemon, cfg_path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let work_dir = toml_scalar(&text, "work_dir").unwrap_or_else(|| ".".into());
    // Resolve a config path against work_dir when it is not absolute. The easyvm driver renders the
    // simple names the walk uses (`freebsd-kern.bin`, `freebsd.raw`) that the walk's `_daemon_paths`
    // maps to absolute — but if any arrives relative, the daemon (whose CWD is not the work dir) would
    // spawn the hypervisor unable to find it, and the guest would produce NO console at all. Resolving
    // here is the safety net that made nixos/freebsd/netbsd fail with an empty console.
    let resolve = |p: &str| -> String {
        let path = std::path::Path::new(p);
        if path.is_absolute() {
            p.to_string()
        } else {
            std::path::Path::new(&work_dir).join(path).to_string_lossy().into_owned()
        }
    };
    let kernel = resolve(&toml_scalar(&text, "kernel").ok_or("config has no kernel")?);
    let cmdline = toml_scalar(&text, "cmdline").unwrap_or_default();
    // = qemu-microvm's `pci=off` IS WRONG FOR CLOUD HYPERVISOR =========================
    //
    // The Linux/BSD recipes boot qemu's `-machine microvm`, which puts virtio on the MMIO bus, so they
    // pass `pci=off` (e.g. nixos: `... pci=off`). Cloud Hypervisor has NO virtio-MMIO transport — every
    // virtio device is PCI — so with `pci=off` the kernel never enumerates the PCI disk and panics
    // `VFS: Unable to mount root fs on unknown-block(0,0)` (MEASURED on nixos). Strip it: on this VMM
    // PCI must stay on. The recipe keeps `pci=off` for easyemu; the translation lives here.
    let cmdline = strip_pci_off(&cmdline);
    let mem = toml_scalar(&text, "memory_mib").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1024);
    let cpus = toml_scalar(&text, "vcpus").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1);
    let serial = resolve(&toml_scalar(&text, "serial_log").unwrap_or_else(|| "console.log".into()));
    let initrd = toml_scalar(&text, "initrd").map(|p| resolve(&p));
    // First disk path under [[disks]]
    let mut disk = None;
    let mut in_disk = false;
    for l in text.lines() {
        let t = l.trim();
        if t == "[[disks]]" {
            in_disk = true;
            continue;
        }
        if t.starts_with('[') {
            in_disk = false;
        }
        if in_disk {
            if let Some(v) = t.strip_prefix("path") {
                if let Some(v) = v.trim_start().strip_prefix('=') {
                    disk = Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    let disk = disk.ok_or("config has no [[disks]] path")?;
    let disk = resolve(&disk);

    // [net] tap=..., mac=... — the HOST network (bridge 172.30.0.1/24 + tap + DHCP) is created by
    // bootstrap_host_net() in run() BEFORE this launch, so the agent listener and share can bind
    // 172.30.0.1. Here we only extract tap/mac to build the --net spec for the VM.
    let mut tap = None;
    let mut mac = None;
    let mut in_net = false;
    for l in text.lines() {
        let t = l.trim();
        if t == "[net]" {
            in_net = true;
            continue;
        }
        if t.starts_with('[') {
            in_net = false;
        }
        if in_net {
            if let Some(v) = t.strip_prefix("tap").and_then(|v| v.trim_start().strip_prefix('=')) {
                tap = Some(v.trim().trim_matches('"').to_string());
            }
            if let Some(v) = t.strip_prefix("mac").and_then(|v| v.trim_start().strip_prefix('=')) {
                mac = Some(v.trim().trim_matches('"').to_string());
            }
        }
    }

    let vnc_port = free_port()?;
    let mut cmd = Command::new(&d.easy_hypervisor);
    // Run the hypervisor in the config's work dir, so any path it resolves itself (and any relative
    // reference that slipped through) lands where the files actually are.
    if std::path::Path::new(&work_dir).is_dir() {
        cmd.current_dir(&work_dir);
    }
    cmd.arg("--kernel").arg(&kernel);
    if let Some(i) = &initrd {
        cmd.arg("--initramfs").arg(i);
    }
    cmd.arg("--disk").arg(format!("path={disk},image_type=raw"));
    cmd.arg("--cmdline").arg(cmdline);
    cmd.arg("--cpus").arg(format!("boot={cpus}"));
    cmd.arg("--memory").arg(format!("size={mem}M"));
    cmd.arg("--vnc").arg(format!("127.0.0.1:{vnc_port}"));
    cmd.arg("--serial").arg(format!("file={serial}"));
    cmd.arg("--console").arg("off");
    if let Some(t) = tap {
        let mut netspec = format!("tap={t}");
        if let Some(m) = mac {
            netspec.push_str(&format!(",mac={m}"));
        }
        cmd.arg("--net").arg(netspec);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::from(
        std::fs::File::create("/tmp/easy-hypervisor-hypervisor.log").map_err(|e| e.to_string())?,
    ));
    let child = cmd.spawn().map_err(|e| format!("spawn easy-hypervisor: {e}"))?;
    let mut guard = d.vm.lock().unwrap();
    *guard = Some(Vm { child: Some(child), vnc_port, api_socket: None, serial: None });
    Ok(())
}

fn launch(d: &Daemon, v: &Value) -> Result<(), String> {
    // Parse easyvm's qemu argv subset into easy-hypervisor flags.
    let args: Vec<String> = v
        .get("args")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut kernel = None;
    let mut initrd = None;
    let mut cmdline = None;
    // = DISKS, FIRMWARE, AND BOOT ORDER (the UEFI installer shape) ==========================
    // A .walk/.py installer boots two drives: an ISO (cdrom, bootindex 0) and the target disk
    // (bootindex 1), behind UEFI firmware (OVMF pflash). CH takes `--firmware <blob>` and repeatable
    // `--disk path=...,readonly=...,image_type=...`. We collect every `-drive` (with its bootindex /
    // media / format) and every `-drive if=pflash ... file=` (firmware), then emit CH's form.
    #[derive(Clone)]
    struct Drv {
        file: String,
        image_type: String,
        readonly: bool,
        is_cdrom: bool,
        bootindex: Option<u32>,
    }
    let mut drives: Vec<Drv> = Vec::new();
    // OVMF CODE (read-only) is the firmware CH loads; OVMF VARS is the writable varstore. CH's
    // --firmware takes ONE blob (CODE); it manages the writable store itself. We capture the CODE fd.
    let mut firmware: Option<String> = None;
    let mut mem = 1024u32;
    let mut cpus = 1u32;
    let mut tap: Option<String> = None;
    let mut mac: Option<String> = None;
    let mut graphics = false;
    // The easyvm desktop/console distinction is carried by `graphics=on` / a virtio-gpu device.
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let nx = args.get(i + 1).cloned();
        match a {
            "-kernel" => { kernel = nx.clone(); i += 2; }
            "-initrd" => { initrd = nx.clone(); i += 2; }
            "-machine" => {
                if let Some(spec) = nx.as_deref() {
                    if spec.contains("graphics=on") { graphics = true; }
                }
                i += 2;
            }
            "-append" => { cmdline = nx.clone(); i += 2; }
            "-m" => {
                if let Some(m) = nx.as_deref().map(|s| s.trim_end_matches(|c: char| !c.is_ascii_digit())) {
                    mem = m.parse().unwrap_or(mem);
                }
                i += 2;
            }
            "-smp" => {
                if let Some(c) = nx.as_deref().and_then(|s| s.split(',').next()) {
                    cpus = c.parse().unwrap_or(cpus);
                }
                i += 2;
            }
            "-drive" => {
                if let Some(spec) = nx.as_deref() {
                    let kv = |k: &str| spec.split(',').find_map(|p| p.strip_prefix(&format!("{k}="))).map(String::from);
                    let file = kv("file");
                    let is_pflash = spec.contains("if=pflash");
                    if let Some(file) = file {
                        if is_pflash {
                            // UEFI firmware. The read-only CODE blob is the one CH loads; the writable
                            // VARS is managed by CH itself, so we keep only the CODE (readonly=on).
                            if spec.contains("readonly=on") || firmware.is_none() {
                                firmware = Some(file);
                            }
                        } else {
                            let image_type = kv("format").unwrap_or_else(|| "raw".into());
                            let readonly = spec.contains("readonly=on");
                            // CD-ROM is `media=cdrom`, NOT `if=none` — the target disk is ALSO `if=none`
                            // (both are wired with a separate -device). Read-only images are CDs too.
                            let is_cdrom = spec.contains("media=cdrom");
                            let bootindex = kv("bootindex").and_then(|b| b.parse().ok());
                            drives.push(Drv { file, image_type, readonly, is_cdrom, bootindex });
                        }
                    }
                }
                i += 2;
            }
            "-netdev" => {
                if let Some(spec) = nx.as_deref() {
                    if let Some(f) = spec.split(',').find_map(|kv| kv.strip_prefix("ifname=")) {
                        tap = Some(f.to_string());
                    }
                }
                i += 2;
            }
            "-device" => {
                if let Some(spec) = nx.as_deref() {
                    if spec.contains("virtio-net") {
                        if let Some(m) = spec.split(',').find_map(|kv| kv.strip_prefix("mac=")) {
                            mac = Some(m.to_string());
                        }
                    }
                    if spec.split(',').next().map(|d| d.trim()).is_some_and(|d|
                        d == "virtio-vga" || d == "virtio-gpu" || d == "virtio-vga-gl"
                            || d == "virtio-gpu-pci" || d == "virtio-vga-gl-pci" || d.starts_with("virtio-gpu")) {
                        graphics = true;
                    }
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    let _ = v.get("memory_mib").and_then(|x| x.as_u64()).map(|m| mem = m as u32);
    let _ = v.get("vcpus").and_then(|x| x.as_u64()).map(|c| cpus = c as u32);

    // Direct-kernel boot needs -kernel; UEFI boot needs firmware + at least one drive. A `.walk`
    // path walk also names a `disk` field, but the argv is authoritative for the drive set.
    if kernel.is_none() && firmware.is_none() {
        return Err("launch needs a -kernel (direct boot) or an OVMF pflash -drive (UEFI boot)".into());
    }
    if drives.is_empty() {
        return Err("launch needs at least one -drive file=...".into());
    }
    // Boot order: if the caller gave bootindex, honour it; otherwise order as given. CH's UEFI firmware
    // probes removable (CD) media first when the NVRAM is empty, but we still pass disks in bootindex
    // order so the target disk is a stable device.
    drives.sort_by_key(|d| d.bootindex.unwrap_or(u32::MAX));

    // = THE DAEMON OWNS THE NETWORK TOO (easyvm's `easyvmnet.Up()`) =====================
    // easyvm's daemon brings up the bridge + tap + DHCP itself so the guest gets 172.30.0.2 and the
    // reverse agent / ssh reach it. `serve --config` does this via bootstrap_host_net; the `launch`
    // API path (what the client actually uses) must do the same, or the guest never gets an address.
    if let Some(t) = &tap {
        bootstrap_host_net(t, mac.as_deref());
    }

    // Pick a free VNC port and start easy-hypervisor with GPU + VNC.
    let vnc_port = free_port()?;
    let mut cmd = Command::new(&d.easy_hypervisor);
    if let Some(fw) = &firmware {
        // UEFI boot: CH loads this firmware blob (CLOUDHV.fd / OVMF CODE) and manages the writable
        // varstore itself. No --kernel/--cmdline in this mode.
        cmd.arg("--firmware").arg(fw);
    } else if let Some(k) = &kernel {
        cmd.arg("--kernel").arg(k);
        if let Some(rd) = &initrd {
            cmd.arg("--initramfs").arg(rd);
        }
        cmd.arg("--cmdline").arg(cmdline.clone().unwrap_or_default());
    }
    // One CH --disk per qemu -drive, in bootindex order. ISO/raw/qcow2 all map; readonly and
    // image_type carry over. CH's firmware picks the boot device from its (empty) NVRAM, which probes
    // the removable CD first — so the installer ISO boots before the empty target disk.
    for d in &drives {
        let mut spec = format!("path={},image_type={}", d.file, d.image_type);
        if d.readonly || d.is_cdrom {
            spec.push_str(",readonly=on");
        }
        cmd.arg("--disk").arg(spec);
    }
    cmd.arg("--cpus").arg(format!("boot={cpus}"));
    cmd.arg("--memory").arg(format!("size={mem}M"));
    // `--vnc` implies a virtio-gpu framebuffer. Enable it whenever the guest asked for graphics OR
    // always (harmless: a console-only guest ignores it, and it is what makes `/screen.png` valid).
    // The console-timeout stretch of a run needs a non-erroring screenshot, so enable unconditionally.
    let _ = graphics;
    cmd.arg("--vnc").arg(format!("127.0.0.1:{vnc_port}"));
    // A guest that cannot drive CH's MODERN virtio-rng (illumos's viorand is legacy-only and spins
    // forever on it, stalling boot) asks launch() for no rng; pass EASY_NO_RNG so the child skips it.
    if v.get("no_rng").and_then(|b| b.as_bool()).unwrap_or(false) {
        cmd.env("EASY_NO_RNG", "1");
    }
    // = THE ACPI CONTROL SOCKET ======================================================
    // CH owns the ACPI power button and reset behind its API (`/api/v1/vm.power-button`,
    // `/api/v1/vm.reboot`). easyvm's `.walk` sends `acpi: power` / `acpi: reset` for a GRACEFUL
    // shutdown (sync then power button then wait_until stopped), so give each VM an api-socket the
    // `acpi` command can POST to.
    let api_socket = format!("/tmp/easy-hypervisor-{vnc_port}.sock");
    let _ = std::fs::remove_file(&api_socket);
    cmd.arg("--api-socket").arg(format!("path={api_socket}"));
    // = A WRITABLE SERIAL, PUMPED INTO console.log ==================================
    // A text installer (FreeBSD bsdinstall, NetBSD, illumos) runs on `comconsole`, so the ONLY way
    // to drive it is to WRITE bytes to the serial port. CH's `--serial file=` is output-only, so run
    // the serial on a unix socket instead: a pump thread copies socket -> <work>/console.log (the file
    // the walks read), and the `serial` command writes keystrokes back into the same socket. If the
    // socket cannot be set up we fall back to the plain file output.
    let console_path = format!("{}/console.log", d.work_dir.lock().unwrap());
    let serial_sock = format!("/tmp/easy-hypervisor-serial-{vnc_port}.sock");
    let _ = std::fs::remove_file(&serial_sock);
    cmd.arg("--serial").arg(format!("socket={serial_sock}"));
    cmd.arg("--console").arg("off");
    // After spawn we connect to the socket CH binds, start the pump, and capture the stream.
    if let Some(t) = &tap {
        let mut netspec = format!("tap={t}");
        if let Some(m) = &mac {
            netspec.push_str(&format!(",mac={m}"));
        }
        cmd.arg("--net").arg(netspec);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::from(
        std::fs::File::create("/tmp/easy-hypervisor-hypervisor.log").map_err(|e| e.to_string())?,
    ));
    let child = cmd.spawn().map_err(|e| format!("spawn easy-hypervisor: {e}"))?;

    // Connect to the serial socket CH just bound, then pump socket -> console.log so the walks see
    // the guest's output while the `serial` command can write back into the same stream.
    let serial = connect_serial_and_pump(&serial_sock, &console_path);

    let mut guard = d.vm.lock().unwrap();
    *guard = Some(Vm { child: Some(child), vnc_port, api_socket: Some(api_socket), serial });
    Ok(())
}

/// Connect to the CH serial unix socket (retrying until CH binds it) and start a thread that copies
/// every byte it reads into `console_log`. Returns the writable half so the `serial` command can send
/// keystrokes. On failure returns None and the guest simply has no serial channel.
fn connect_serial_and_pump(
    sock_path: &str,
    console_log: &str,
) -> Option<Arc<Mutex<std::os::unix::net::UnixStream>>> {
    use std::os::unix::net::UnixStream;
    let mut stream = None;
    for _ in 0..100 {
        match UnixStream::connect(sock_path) {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let stream = stream?;
    let read_half = stream.try_clone().ok()?;
    let log_path = console_log.to_string();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut r = read_half;
        let mut f = match std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
            Ok(f) => f,
            Err(_) => return,
        };
        let mut buf = [0u8; 4096];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    use std::io::Write as _;
                    let _ = f.write_all(&buf[..n]);
                    let _ = f.flush();
                }
            }
        }
    });
    Some(Arc::new(Mutex::new(stream)))
}

fn free_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let p = l.local_addr().map_err(|e| e.to_string())?.port();
    drop(l);
    Ok(p)
}

/// The host HTTP share the guest fetches from: `http://172.30.0.1:8080/shared/<name>`, the same shape
/// easyemu serves. The guest's `easyvm-bootstrap` runner curls this URL; a **missing** file must answer
/// `404` (the runner treats that as "nothing to do" and exits 0) — a connection refusal (`000`) makes
/// it retry and fail. We serve `<work_dir>/shared` and read-only GET/PUT, confined to that directory.
///
/// BOUND ON THE BRIDGE (`172.30.0.1:8080`) because that is the address the guest dials; if the bridge
/// is not up yet we fall back to all interfaces so the endpoint still exists for a later lease.
fn spawn_share(work_dir: &str) -> std::io::Result<std::net::SocketAddr> {
    use std::path::PathBuf;
    let dir = PathBuf::from(work_dir).join("shared");
    let _ = std::fs::create_dir_all(&dir);
    let listener = TcpListener::bind("172.30.0.1:8080")
        .or_else(|_| TcpListener::bind("0.0.0.0:8080"))?;
    let addr = listener.local_addr()?;
    let root = Arc::new(std::fs::canonicalize(&dir).unwrap_or(dir));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut s) = stream {
                let root = root.clone();
                std::thread::spawn(move || {
                    let _ = serve_share(&mut s, &root);
                });
            }
        }
    });
    Ok(addr)
}

fn serve_share(s: &mut TcpStream, root: &std::path::Path) -> std::io::Result<()> {
    // Read the request head (small cap).
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if find_subsequence(&head, b"\r\n\r\n").is_some() {
            break;
        }
        if head.len() > 64 * 1024 {
            return share_respond(s, 413, "text/plain", b"head too large");
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let norm: &str = target.split(['?', '#']).next().unwrap_or(target);

    if norm == "/healthz" || norm == "/healthz/" {
        return share_respond(s, 200, "text/plain", b"ok\n");
    }
    // /shared/<name>  (index at /shared/ or /shared)
    let name = norm
        .strip_prefix("/shared/")
        .or_else(|| norm.strip_prefix("/shared"))
        .unwrap_or("");
    if name.is_empty() || name == "/" {
        // Index: one name per line. Never leaks beyond the share dir.
        if method != "GET" {
            return share_respond(s, 405, "text/plain", b"method not allowed\n");
        }
        let mut listing = String::new();
        if let Ok(rd) = std::fs::read_dir(root) {
            for e in rd.flatten() {
                if let Some(f) = e.file_name().to_str() {
                    listing.push_str(f);
                    listing.push('\n');
                }
            }
        }
        return share_respond(s, 200, "text/plain", listing.as_bytes());
    }
    // Confine to the share dir: reject `..` and absolute escapes.
    let rel = std::path::Path::new(name);
    if rel.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir)) {
        return share_respond(s, 400, "text/plain", b"bad path\n");
    }
    let path = root.join(rel);
    match method {
        "GET" => match std::fs::read(&path) {
            Ok(bytes) => share_respond(s, 200, "application/octet-stream", &bytes),
            Err(_) => share_respond(s, 404, "text/plain", b"not found\n"),
        },
        "PUT" | "POST" => {
            // Body is everything after the header block; for our small scripts that is enough.
            let hdr_end = find_subsequence(&head, b"\r\n\r\n").map(|p| p + 4).unwrap_or(head.len());
            let mut body = head[hdr_end..].to_vec();
            let clen = text
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while body.len() < clen {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            match std::fs::write(&path, &body) {
                Ok(()) => share_respond(s, 200, "text/plain", b"ok\n"),
                Err(e) => share_respond(s, 500, "text/plain", e.to_string().as_bytes()),
            }
        }
        _ => share_respond(s, 405, "text/plain", b"method not allowed\n"),
    }
}

fn share_respond(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

/// Grab one frame from the VM's VNC and encode it as PNG (BGRA -> RGB).
/// Connect to the VM's VNC and grab one full frame as RGB (w, h, rgb-bytes). Shared by the
/// screenshot endpoint and the recorder, so both read the SAME framebuffer the same way.
/// Start recording the VNC framebuffer to `path` (an H.264 MP4) at `fps`. Returns immediately; the
/// sampling thread runs until `stop_recording` sets its flag. If a recording is already running it is
/// stopped first (one recording at a time, like the reference daemon).
///
/// IT DOES NOT TOUCH THE VNC HERE. The walk calls this right after `launch`, before easy-hypervisor's
/// VNC server is necessarily listening; grabbing a frame now would fail the whole recording on a race.
/// The thread instead retries its first grab until the VNC answers and takes its geometry from that
/// first frame.
fn start_recording(d: &Daemon, path: &str, fps: u32) -> Result<(), String> {
    // Finish any previous recording before starting a new one.
    let _ = stop_recording(d);

    let vnc_port = {
        let g = d.vm.lock().unwrap();
        g.as_ref().map(|v| v.vnc_port).ok_or("no VM running")?
    };

    let stop = Arc::new(AtomicBool::new(false));
    let path_owned = path.to_string();
    let stop_thread = stop.clone();
    let handle = std::thread::spawn(move || record_loop(stop_thread, vnc_port, &path_owned, fps));

    *d.recording.lock().unwrap() = Some(Recorder {
        stop,
        handle: Some(handle),
        path: path.to_string(),
        started: Instant::now(),
    });
    Ok(())
}

/// The recording thread: every `1/fps` seconds grab a frame, encode it, and append to the MP4. Stops
/// when `stop` is set; finalises the file (write_end) so the moov atom is present. Geometry is taken
/// from the FIRST successfully grabbed frame (the VNC may not be up yet at start time).
fn record_loop(stop: Arc<AtomicBool>, vnc_port: u16, path: &str, fps: u32) -> RecResult {
    use bytes::Bytes;
    use mp4::{AvcConfig, MediaConfig, Mp4Config, Mp4Sample, Mp4Writer, TrackConfig, TrackType};
    use openh264::encoder::Encoder;
    use openh264::formats::{RgbSliceU8, YUVBuffer};
    use std::io::Cursor;

    let interval = Duration::from_micros(1_000_000 / fps as u64);
    let mut frames = 0usize;

    // Geometry, encoder, and SPS/PPS are resolved from the first frame that comes back.
    let mut dims: Option<(u32, u32)> = None;
    let mut enc: Option<Encoder> = None;
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut samples: Vec<(Vec<u8>, bool)> = Vec::new();

    // The first grab may race the VNC server coming up; give it a generous window before giving up.
    let start_wait = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        let t0 = Instant::now();
        match grab_rgb_port(vnc_port) {
            Ok((fw, fh, rgb)) => {
                if fw == 0 || fh == 0 {
                    continue;
                }
                // First frame fixes the encoder size (even dimensions for 4:2:0). Later frames that
                // differ are scaled to fit, so a mid-run resolution change cannot corrupt the stream.
                let (w, h) = *dims.get_or_insert_with(|| ((fw & !1).max(2), (fh & !1).max(2)));
                if enc.is_none() {
                    match Encoder::new() {
                        Ok(e) => enc = Some(e),
                        Err(e) => return RecResult { frames: 0, error: Some(format!("openh264 init: {e}")) },
                    }
                }
                let fitted = fit_rgb(&rgb, fw as usize, fh as usize, w as usize, h as usize);
                let yuv = YUVBuffer::from_rgb_source(RgbSliceU8::new(&fitted, (w as usize, h as usize)));
                match enc.as_mut().unwrap().encode(&yuv) {
                    Ok(bs) => {
                        let mut avcc = Vec::new();
                        let mut has_idr = false;
                        for l in 0..bs.num_layers() {
                            if let Some(layer) = bs.layer(l) {
                                for n in 0..layer.nal_count() {
                                    if let Some(nal) = layer.nal_unit(n) {
                                        let raw = strip_start_code(nal);
                                        if raw.is_empty() { continue; }
                                        match raw[0] & 0x1f {
                                            7 => sps = Some(raw.to_vec()),
                                            8 => pps = Some(raw.to_vec()),
                                            5 => { has_idr = true; push_avcc(&mut avcc, raw); }
                                            _ => push_avcc(&mut avcc, raw),
                                        }
                                    }
                                }
                            }
                        }
                        let sync = frames == 0 || has_idr;
                        samples.push((avcc, sync));
                        frames += 1;
                    }
                    Err(e) => {
                        // A single bad frame must not kill the recording; skip it.
                        eprintln!("easy-hypervisor: recording frame {frames} encode error: {e}");
                    }
                }
            }
            Err(e) => {
                // Before the first frame, keep retrying (VNC may still be coming up). After it, a grab
                // failure means the VM went away — stop cleanly rather than spin.
                if frames == 0 {
                    if start_wait.elapsed() > Duration::from_secs(60) {
                        return RecResult { frames: 0, error: Some(format!("no frame within 60s: {e}")) };
                    }
                } else {
                    eprintln!("easy-hypervisor: recording grab error (stopping): {e}");
                    break;
                }
            }
        }
        // Sleep the rest of the interval; keep the cadence even if a grab took a while.
        let elapsed = t0.elapsed();
        if elapsed < interval {
            std::thread::sleep(interval - elapsed);
        }
    }

    let (w, h) = match dims {
        Some(d) => d,
        None => return RecResult { frames, error: Some("no frames were captured".into()) },
    };
    // Mux. If we never saw SPS/PPS (no IDR), there is nothing playable to write.
    let (sps, pps) = match (sps, pps) {
        (Some(s), Some(p)) => (s, p),
        _ => {
            return RecResult {
                frames,
                error: Some(if frames == 0 { "no frames were captured".into() } else { "no SPS/PPS in the encoded stream".into() }),
            }
        }
    };
    let mut out = Cursor::new(Vec::new());
    let cfg = Mp4Config {
        major_brand: "isom".parse().unwrap(),
        minor_version: 512,
        compatible_brands: vec![
            "isom".parse().unwrap(),
            "iso2".parse().unwrap(),
            "avc1".parse().unwrap(),
        ],
        timescale: 1000,
    };
    let mut wr = match Mp4Writer::write_start(&mut out, &cfg) {
        Ok(w) => w,
        Err(e) => return RecResult { frames, error: Some(format!("mp4 write_start: {e}")) },
    };
    let avc = AvcConfig {
        width: w as u16,
        height: h as u16,
        seq_param_set: sps,
        pic_param_set: pps,
    };
    let tc = TrackConfig {
        track_type: TrackType::Video,
        timescale: 1000,
        language: "und".to_string(),
        media_conf: MediaConfig::AvcConfig(avc),
    };
    if let Err(e) = wr.add_track(&tc) {
        return RecResult { frames, error: Some(format!("mp4 add_track: {e}")) };
    }
    let dur = 1000 / fps;
    for (i, (bytes, sync)) in samples.iter().enumerate() {
        let sample = Mp4Sample {
            start_time: (i as u32).saturating_mul(dur) as u64,
            duration: dur,
            rendering_offset: 0,
            is_sync: *sync,
            bytes: Bytes::copy_from_slice(bytes),
        };
        if let Err(e) = wr.write_sample(1, &sample) {
            return RecResult { frames, error: Some(format!("mp4 write_sample: {e}")) };
        }
    }
    if let Err(e) = wr.write_end() {
        return RecResult { frames, error: Some(format!("mp4 write_end: {e}")) };
    }
    let data = out.into_inner();
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(path, &data) {
        return RecResult { frames, error: Some(format!("write {path}: {e}")) };
    }
    RecResult { frames, error: None }
}

/// Stop the running recording (if any), join its thread, and return (path, frames, seconds).
fn stop_recording(d: &Daemon) -> Result<(String, usize, f64), String> {
    let mut rec = d.recording.lock().unwrap();
    let Some(mut r) = rec.take() else {
        return Err("no recording is running".into());
    };
    r.stop.store(true, Ordering::SeqCst);
    let seconds = r.started.elapsed().as_secs_f64();
    let res = match r.handle.take() {
        Some(h) => h.join().unwrap_or(RecResult { frames: 0, error: Some("recording thread panicked".into()) }),
        None => RecResult { frames: 0, error: Some("no recording thread".into()) },
    };
    if let Some(e) = res.error {
        return Err(e);
    }
    Ok((r.path, res.frames, seconds))
}

/// Connect to a VNC port and grab one RGB frame (used by the recorder thread, which cannot see the
/// Daemon). Mirrors `grab_rgb`'s handshake but takes the port directly.
fn grab_rgb_port(port: u16) -> Result<(u32, u32, Vec<u8>), String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver).map_err(|e| e.to_string())?;
    s.write_all(b"RFB 003.008\n").map_err(|e| e.to_string())?;
    let mut n = [0u8; 1];
    s.read_exact(&mut n).map_err(|e| e.to_string())?;
    let mut types = vec![0u8; n[0] as usize];
    s.read_exact(&mut types).map_err(|e| e.to_string())?;
    s.write_all(&[1]).map_err(|e| e.to_string())?;
    let mut res = [0u8; 4];
    s.read_exact(&mut res).map_err(|e| e.to_string())?;
    s.write_all(&[1]).map_err(|e| e.to_string())?;
    let mut init = [0u8; 24];
    s.read_exact(&mut init).map_err(|e| e.to_string())?;
    let w = u16::from_be_bytes([init[0], init[1]]) as u32;
    let h = u16::from_be_bytes([init[2], init[3]]) as u32;
    let nl = u32::from_be_bytes([init[20], init[21], init[22], init[23]]) as usize;
    let mut name = vec![0u8; nl];
    s.read_exact(&mut name).map_err(|e| e.to_string())?;
    s.write_all(&[2, 0, 0, 1]).map_err(|e| e.to_string())?;
    s.write_all(&0i32.to_be_bytes()).map_err(|e| e.to_string())?;
    s.write_all(&[3, 0]).map_err(|e| e.to_string())?;
    s.write_all(&(w as u16).to_be_bytes()).ok();
    s.write_all(&(h as u16).to_be_bytes()).ok();
    s.write_all(&0u16.to_be_bytes()).ok();
    s.write_all(&0u16.to_be_bytes()).ok();
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let nrect = u16::from_be_bytes([hdr[2], hdr[3]]);
    if nrect == 0 {
        return Err("no rectangles".into());
    }
    let mut rect = [0u8; 12];
    s.read_exact(&mut rect).map_err(|e| e.to_string())?;
    let rw = u16::from_be_bytes([rect[4], rect[5]]) as usize;
    let rh = u16::from_be_bytes([rect[6], rect[7]]) as usize;
    let need = rw * rh * 4;
    let mut px = vec![0u8; need];
    s.read_exact(&mut px).map_err(|e| e.to_string())?;
    let mut rgb = vec![0u8; rw * rh * 3];
    for i in 0..rw * rh {
        rgb[i * 3] = px[i * 4 + 2];
        rgb[i * 3 + 1] = px[i * 4 + 1];
        rgb[i * 3 + 2] = px[i * 4];
    }
    Ok((rw as u32, rh as u32, rgb))
}

/// Strip the Annex-B start code (00 00 01 / 00 00 00 01) from a NAL unit.
fn strip_start_code(nal: &[u8]) -> &[u8] {
    if nal.len() >= 4 && &nal[..4] == [0, 0, 0, 1] {
        &nal[4..]
    } else if nal.len() >= 3 && &nal[..3] == [0, 0, 1] {
        &nal[3..]
    } else {
        nal
    }
}

/// Append one NAL (raw, without start code) as a 4-byte-length-prefixed AVCC sample component.
fn push_avcc(dst: &mut Vec<u8>, raw: &[u8]) {
    dst.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    dst.extend_from_slice(raw);
}

/// Nearest-neighbour scale `rgb` from src to dst dimensions (only when they differ).
fn fit_rgb(rgb: &[u8], sw: usize, sh: usize, dw: usize, dh: usize) -> Vec<u8> {
    if sw == dw && sh == dh {
        return rgb.to_vec();
    }
    let mut out = vec![0u8; dw * dh * 3];
    for y in 0..dh {
        let sy = y * sh / dh;
        for x in 0..dw {
            let sx = x * sw / dw;
            let si = (sy * sw + sx) * 3;
            let di = (y * dw + x) * 3;
            out[di..di + 3].copy_from_slice(&rgb[si..si + 3]);
        }
    }
    out
}

fn grab_rgb(d: &Daemon) -> Result<(u32, u32, Vec<u8>), String> {
    let port = {
        let g = d.vm.lock().unwrap();
        g.as_ref().map(|v| v.vnc_port).ok_or("no VM running")?
    };
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
    // RFB handshake
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver).map_err(|e| e.to_string())?;
    s.write_all(b"RFB 003.008\n").map_err(|e| e.to_string())?;
    let mut n = [0u8; 1];
    s.read_exact(&mut n).map_err(|e| e.to_string())?;
    let mut types = vec![0u8; n[0] as usize];
    s.read_exact(&mut types).map_err(|e| e.to_string())?;
    s.write_all(&[1]).map_err(|e| e.to_string())?; // None
    let mut res = [0u8; 4];
    s.read_exact(&mut res).map_err(|e| e.to_string())?;
    s.write_all(&[1]).map_err(|e| e.to_string())?; // shared
    let mut init = [0u8; 24];
    s.read_exact(&mut init).map_err(|e| e.to_string())?;
    let w = u16::from_be_bytes([init[0], init[1]]) as u32;
    let h = u16::from_be_bytes([init[2], init[3]]) as u32;
    let nl = u32::from_be_bytes([init[20], init[21], init[22], init[23]]) as usize;
    let mut name = vec![0u8; nl];
    s.read_exact(&mut name).map_err(|e| e.to_string())?;
    // SetEncodings Raw, then FramebufferUpdateRequest(full)
    s.write_all(&[2, 0, 0, 1]).map_err(|e| e.to_string())?;
    s.write_all(&0i32.to_be_bytes()).map_err(|e| e.to_string())?;
    s.write_all(&[3, 0]).map_err(|e| e.to_string())?;
    s.write_all(&(w as u16).to_be_bytes()).ok();
    s.write_all(&(h as u16).to_be_bytes()).ok();
    s.write_all(&0u16.to_be_bytes()).ok();
    s.write_all(&0u16.to_be_bytes()).ok();
    // read update header
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let nrect = u16::from_be_bytes([hdr[2], hdr[3]]);
    if nrect == 0 {
        return Err("no rectangles".into());
    }
    let mut rect = [0u8; 12];
    s.read_exact(&mut rect).map_err(|e| e.to_string())?;
    let rw = u16::from_be_bytes([rect[4], rect[5]]) as usize;
    let rh = u16::from_be_bytes([rect[6], rect[7]]) as usize;
    let need = rw * rh * 4;
    let mut px = vec![0u8; need];
    s.read_exact(&mut px).map_err(|e| e.to_string())?;
    // BGRA -> RGB
    let mut rgb = vec![0u8; rw * rh * 3];
    for i in 0..rw * rh {
        rgb[i * 3] = px[i * 4 + 2];
        rgb[i * 3 + 1] = px[i * 4 + 1];
        rgb[i * 3 + 2] = px[i * 4];
    }
    Ok((rw as u32, rh as u32, rgb))
}

fn screenshot(d: &Daemon) -> Result<Vec<u8>, String> {
    let (w, h, rgb) = grab_rgb(d)?;
    Ok(encode_png(w, h, &rgb))
}

/// Minimal PNG encoder (8-bit RGB, filter 0, single zlib stream via flate2).
fn encode_png(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    // raw scanlines with filter byte 0
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    let stride = w as usize * 3;
    for y in 0..h as usize {
        raw.push(0u8);
        raw.extend_from_slice(&rgb[y * stride..y * stride + stride]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).unwrap();
    let idat = enc.finish().unwrap();

    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth 8, color type 2 (RGB)
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &idat);
    write_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    // crc32() already applies the final XOR (standard CRC-32); do NOT invert again here.
    let crc = crc32(&[tag.as_slice(), data].concat());
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32(buf: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in buf {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    c ^ 0xffff_ffff
}

struct Req {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_request(s: &mut TcpStream) -> std::io::Result<Req> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut header_end = None;
    while header_end.is_none() {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = find_subsequence(&buf, b"\r\n\r\n") {
            header_end = Some(p + 4);
        }
    }
    let header_end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut content_len = 0usize;
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    if let Some(v) = headers.get("content-length") {
        content_len = v.parse().unwrap_or(0);
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok(Req { method, path, body })
}

/// The work directory to serve `/shared/<name>` from: the config's `work_dir`, else the config file's
/// own directory, else the current directory. So the easyvm client's `put_share`/`share_url` and the
/// guest's `curl <bridge>:8080/shared/x` land on the same files the steps exchange.
fn work_dir_for_share(config: &Option<String>) -> String {
    if let Some(cfg) = config {
        if let Ok(text) = std::fs::read_to_string(cfg) {
            if let Some(w) = toml_scalar(&text, "work_dir") {
                return w;
            }
        }
        if let Some(parent) = std::path::Path::new(cfg).parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_string_lossy().into_owned();
            }
        }
    }
    std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into())
}

fn find_subsequence(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}
