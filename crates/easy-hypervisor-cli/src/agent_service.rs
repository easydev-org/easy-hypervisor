//! Per-VM **data-plane** agent service.
//!
//! DESIGN (step 1 toward the OpenVMM/mesh layering): the reverse-agent *channel* (the TCP
//! listener the guest's `vm-agent` dials out to, plus the live `AgentSession`) belongs to the VM's
//! DATA PLANE — i.e. it runs in the VM child process (`run`), not in the leader/control plane. The
//! leader (`supervise`) does not touch the guest session directly; it forwards `agent` requests over
//! a unix socket (`<work_dir>/agent.sock`) that this module serves. That keeps the control plane free
//! of guest-facing socket state and matches "channel belongs to the data plane".
//!
//! Wire protocol on the unix socket: one request line `{"op":"info|healthz|exec|shutdown", ...}` +
//! one response line `{...}` (small JSON). `exec` carries `{"sh":..}` or `{"argv":[..]}`, `timeout_sec`.
//! The leader's `agent` command and the HTTP `/api/command {"command":"agent",...}` both translate to
//! this. No new crate deps (std + serde_json + the existing agent_reverse module).

#[cfg(feature = "agent-protocol")]
use easy_hypervisor_vmm::agent_reverse::{AgentListener, AgentSession};
#[cfg(feature = "agent-protocol")]
use std::sync::Arc;
// I/O traits used by the always-built unix-socket plumbing (`request_via_socket`).
use std::io::{BufRead, BufReader, Write};

/// The data-plane agent handle held by the VM child. The TCP listener is bound here (guest dials out);
/// the session table is a single live session (one guest). A unix-socket RPC loop is spawned so the
/// leader (or an operator tool) can run exec/info/etc. without owning the TCP channel.
#[cfg(feature = "agent-protocol")]
mod proto_impl {
    use super::*;
pub struct AgentService {
    /// Bound TCP address (None for a per-VM unix-socket ingress).
    pub listen_addr: Option<std::net::SocketAddr>,
    pub sock_path: String,
}

impl AgentService {
    /// Serve the leader-facing unix socket around an ALREADY-bound `AgentListener` (e.g. the one the
    /// in-process `serve` daemon owns). Used to expose the SAME data-plane `agent.sock` interface
    /// whether the VM runs in-process (`serve`) or in a child (`supervise`), so clients are identical.
    pub fn serve_socket(listener: Arc<AgentListener>, sock_path: String) -> std::io::Result<()> {
        let listen_addr = listener.local_addr();
        let _ = std::fs::remove_file(&sock_path);
        if let Some(d) = std::path::Path::new(&sock_path).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let unix = std::os::unix::net::UnixListener::bind(&sock_path)?;
        let sock_for_thread = sock_path.clone();
        std::thread::Builder::new()
            .name("agent-rpc".into())
            .spawn(move || {
                for conn in unix.incoming() {
                    let mut s = match conn {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let mut line = String::new();
                    {
                        let rd = match s.try_clone() {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        if BufReader::new(rd).read_line(&mut line).is_err() {
                            continue;
                        }
                    }
                    let reply = handle_request(&listener, line.trim());
                    let _ = s.write_all(reply.as_bytes());
                }
                let _ = std::fs::remove_file(&sock_for_thread);
            })?;
        tracing::info!(listen = ?listen_addr, sock = %sock_path,
            "agent channel (data plane interface) served over unix socket");
        Ok(())
    }

    /// Bind the guest-facing TCP listener AND the leader-facing unix socket. Spawns the accept loop
    /// (already inside `AgentListener::bind`) and the unix-socket RPC loop. Returns the handles.
    pub fn start(
        listen: &str,
        token: String,
        sock_path: String,
    ) -> std::io::Result<AgentService> {
        let listener = Arc::new(if let Some(path) = listen.strip_prefix("unix:") {
            AgentListener::bind_unix(path, "", token).map_err(|e| {
                std::io::Error::new(e.kind(), format!("agent-listen {listen}: {e}"))
            })?
        } else {
            AgentListener::bind(listen, token).map_err(|e| {
                std::io::Error::new(e.kind(), format!("agent-listen {listen}: {e}"))
            })?
        });
        let listen_addr = listener.local_addr();

        // Bind the leader-facing unix socket now (so clients don't race), then serve it on a thread.
        let _ = std::fs::remove_file(&sock_path);
        if let Some(d) = std::path::Path::new(&sock_path).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let unix = std::os::unix::net::UnixListener::bind(&sock_path)?;
        let sock_for_thread = sock_path.clone();
        let l = listener.clone();
        std::thread::Builder::new()
            .name("agent-rpc".into())
            .spawn(move || {
                for conn in unix.incoming() {
                    let mut s = match conn {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let l = l.clone();
                    // One request per connection (matches the leader's simple client).
                    let mut line = String::new();
                    {
                        let rd = match s.try_clone() {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        if BufReader::new(rd).read_line(&mut line).is_err() {
                            continue;
                        }
                    }
                    let reply = handle_request(&l, line.trim());
                    let _ = s.write_all(reply.as_bytes());
                }
                let _ = std::fs::remove_file(&sock_for_thread);
            })?;

        Ok(AgentService {
            listen_addr,
            sock_path,
        })
    }
}

/// Handle one JSON request line against the live guest session and return a JSON response line.
fn handle_request(listener: &AgentListener, line: &str) -> String {
    let req: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return err(&format!("bad json: {e}")),
    };
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let sess = match listener.session() {
        Some(s) => s,
        None => return err("guest agent not connected (it must run `vm-agent -connect <host>:<port>`)"),
    };
    match op {
        "healthz" => match sess.ping() {
            Ok(_) => r#"{"ok":true,"output":"{\"ok\":true}","status":200}"#.to_string(),
            Err(e) => err(&e.to_string()),
        },
        "info" => match sess.info() {
            Ok(i) => {
                let ops: Vec<String> =
                    i.ops.iter().map(|o| json_str(o)).collect();
                let out = format!(
                    "{{\"version\":{},\"protocol\":{},\"os\":{},\"arch\":{},\"privileged\":{},\"ops\":[{}]}}",
                    json_str(&i.version), i.protocol, json_str(&i.os), json_str(&i.arch),
                    i.privileged, ops.join(",")
                );
                ok_wrap(&out, 200)
            }
            Err(e) => err(&e.to_string()),
        },
        "exec" => {
            let sh = req.get("sh").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let argv: Vec<String> = req
                .get("argv")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let timeout = req.get("timeout_sec").and_then(|v| v.as_u64()).unwrap_or(120);
            if sh.is_empty() && argv.is_empty() {
                return err("exec needs sh or argv");
            }
            let t = std::time::Duration::from_secs(timeout.max(1));
            match sess.exec(&sh, &argv, t) {
                Ok(r) => {
                    let mut out = r.stdout;
                    out.extend_from_slice(&r.stderr);
                    ok_wrap(&String::from_utf8_lossy(&out), r.code)
                }
                Err(e) => err(&e.to_string()),
            }
        }
        "shutdown" => match sess.shutdown() {
            Ok(()) => ok_wrap("{\"shutting_down\":true}", 200),
            Err(e) => err(&e.to_string()),
        },
        other => err(&format!("unknown op {other}")),
    }
}

}
#[cfg(feature = "agent-protocol")]
pub use proto_impl::AgentService;

fn ok_wrap(output: &str, status: i32) -> String {
    format!("{{\"ok\":true,\"output\":{},\"status\":{}}}", json_str(output), status)
}
fn err(m: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_str(m))
}
/// Public JSON-string escaper for the leader's error replies (kept separate from the private one used
/// in responses here to avoid a second escaping implementation).
pub fn json_str_pub(s: &str) -> String {
    json_str(s)
}
fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}


/// Leader-side client: send one request to the VM child's agent unix socket and return its reply.
pub fn request_via_socket(sock_path: &str, req: &serde_json::Value) -> Result<String, String> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect agent.sock {sock_path}: {e}"))?;
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    s.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(b"\n").map_err(|e| e.to_string())?;
    let mut resp = String::new();
    {
        let rd = s.try_clone().map_err(|e| e.to_string())?;
        BufReader::new(rd)
            .read_line(&mut resp)
            .map_err(|e| e.to_string())?;
    }
    if resp.is_empty() {
        Err("agent.sock closed without a reply".into())
    } else {
        Ok(resp.trim().to_string())
    }
}
