//! Agent/wire helpers for the daemon: request parsing, standalone agent command encoding, JSON/err
//! formatting, base64, and the raw HTTP response writer. Split out of daemon.rs to keep it under the
//! file-size budget; these are cohesive protocol utilities the HTTP arms call.

use std::io::Write;
use std::net::TcpStream;

#[cfg(feature = "agent-protocol")]
use easy_hypervisor_vmm::agent_reverse::AgentSession;
#[cfg(feature = "agent-protocol")]
use super::agent_listener;

pub(crate) fn parse_agent_request(req: &serde_json::Value) -> (String, String, u64) {
    let path = req
        .get("text")
        .and_then(|v| v.as_str())
        .or_else(|| req.get("agent_path").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let body = if let Some(s) = req.get("agent_body").and_then(|v| v.as_str()) {
        s.to_string()
    } else {
        match req.get("body") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(v) if !v.is_null() => serde_json::to_string(v).unwrap_or_default(),
            _ => String::new(),
        }
    };
    let timeout = req
        .get("timeout_sec")
        .and_then(|v| v.as_u64())
        .unwrap_or(120);
    (path, body, timeout)
}

#[cfg(feature = "agent-protocol")]
pub(crate) fn agent_cmd_standalone(req: &serde_json::Value) -> String {
    let (path, body, timeout) = parse_agent_request(req);
    match agent_listener() {
        Some(listener) => match listener.session() {
            Some(sess) => match agent_reverse_dispatch(&sess, &path, &body, timeout) {
                Ok((output, status)) => format!(
                    "{{\"ok\":true,\"output\":{},\"status\":{}}}", json_str(&output), status),
                Err(e) => err_json(&e),
            },
            None => err_json("the guest agent has not connected yet (it must run `easyvm-agent -connect <host>:<port>` at boot)"),
        },
        None => err_json("no agent channel: start `serve` with --agent-listen <bridge-ip:47590> so the guest's easyvm-agent can connect out"),
    }
}

/// Without the `agent-protocol` feature there is no reverse-agent channel to talk over; the
/// `agent` command reports that instead of pretending the guest is unreachable.
#[cfg(not(feature = "agent-protocol"))]
pub(crate) fn agent_cmd_standalone(_req: &serde_json::Value) -> String {
    err_json("this build has no agent protocol (agent-protocol feature)")
}

pub(crate) fn err_json(m: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_str(m))
}

/// Map the easyvm `/api` agent path onto a protocol-v2 op over the reverse session. Returns
/// `(output, status)` where `status` is the exec exit code (or 200 for non-exec ops), matching how
/// easyvm's `Response{Output, Status}` is read by clients.
#[cfg(feature = "agent-protocol")]
pub(crate) fn agent_reverse_dispatch(
    sess: &AgentSession,
    path: &str,
    body: &str,
    timeout_secs: u64,
) -> Result<(String, i32), String> {
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let t = std::time::Duration::from_secs(timeout_secs.max(1));
    match path.as_str() {
        "/healthz" => { sess.ping().map_err(|e| e.to_string())?; Ok((r#"{"ok":true}"#.to_string(), 200)) }
        "/info" => {
            let i = sess.info().map_err(|e| e.to_string())?;
            let ops: Vec<String> = i.ops.iter().map(|o| format!("\"{}\"", o.replace('"', "\\\""))).collect();
            Ok((format!(
                "{{\"version\":{},\"protocol\":{},\"os\":{},\"arch\":{},\"privileged\":{},\"ops\":[{}]}}",
                json_str(&i.version), i.protocol, json_str(&i.os), json_str(&i.arch), i.privileged, ops.join(",")),
                200))
        }
        "/exec" => {
            let (sh, argv) = parse_exec_body(body)?;
            let r = sess.exec(&sh, &argv, t).map_err(|e| e.to_string())?;
            let mut out = r.stdout;
            out.extend_from_slice(&r.stderr);
            Ok((String::from_utf8_lossy(&out).into_owned(), r.code))
        }
        "/shutdown" => { sess.shutdown().map_err(|e| e.to_string())?; Ok((r#"{"shutting_down":true}"#.to_string(), 200)) }
        other => Err(format!(
            "`agent` does not serve {other} over the reverse channel; it serves /healthz, /info, /exec, /shutdown")),
    }
}

/// Parse an `/exec` body: `{"sh":"..."}` or `{"argv":["prog",...]}` (exactly one).
#[cfg(feature = "agent-protocol")]
pub(crate) fn parse_exec_body(body: &str) -> Result<(String, Vec<String>), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("the /exec body is not JSON: {e}"))?;
    let sh = v
        .get("sh")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let argv: Vec<String> = v
        .get("argv")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if sh.is_empty() && argv.is_empty() {
        return Err("`/exec` needs `sh` or `argv`".into());
    }
    Ok((sh, argv))
}

// ---- PNG encoder (store-only deflate; no external deps) ------------------------------------

pub(crate) fn json_str(s: &str) -> String {
    // Minimal JSON string escaping.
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

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        o.push(T[((n >> 18) & 63) as usize] as char);
        o.push(T[((n >> 12) & 63) as usize] as char);
        o.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        o.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    o
}

pub(crate) fn respond(s: &mut TcpStream, status: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        431 => "Request Header Fields Too Large",
        _ => "OK",
    };
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

