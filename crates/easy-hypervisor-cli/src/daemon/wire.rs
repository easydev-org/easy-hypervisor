//! Agent/wire helpers for the daemon: request parsing, standalone agent command encoding, JSON/err
//! formatting, base64, and the raw HTTP response writer. Split out of daemon.rs to keep it under the
//! file-size budget; these are cohesive protocol utilities the HTTP arms call.

use std::io::Write;
use std::net::TcpStream;

pub(crate) fn parse_agent_request(req: &serde_json::Value) -> (String, String, u64) {
    let path = req
        .get("text")
        .and_then(|v| v.as_str())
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

/// HTTP `/api/command {"command":"agent","text":"/healthz|/info|/exec|/shutdown", ...}` over the
/// evio-channel EVRP bridge. This is the replacement for the reverse `easyvm-agent` channel: the
/// guest's evcore serves EVRP on the evio-channel device; `evio_evrp` speaks the host side.
pub(crate) fn agent_cmd_standalone(req: &serde_json::Value) -> String {
    let (path, body, timeout) = parse_agent_request(req);
    match evio_agent_dispatch(&path, &body, timeout) {
        Ok((output, status)) => format!(
            "{{\"ok\":true,\"output\":{},\"status\":{}}}", json_str(&output), status),
        Err(e) => err_json(&e),
    }
}

pub(crate) fn err_json(m: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_str(m))
}

/// Map the easyvm `/api` agent path onto an EVRP operation over evio-channel. Returns
/// `(output, status)` where `status` is the exec exit code (or 200 for non-exec ops).
#[cfg(feature = "dev-evio")]
pub(crate) fn evio_agent_dispatch(path: &str, body: &str, timeout_secs: u64) -> Result<(String, i32), String> {
    use easy_hypervisor_vmm::evio_evrp;
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    match path.as_str() {
        "/healthz" => { evio_evrp::ping()?; Ok((r#"{"ok":true}"#.to_string(), 200)) }
        "/info" => {
            let i = evio_evrp::info()?;
            let ops: Vec<String> = i.ops.iter().map(|o| json_str(o)).collect();
            Ok((format!(
                "{{\"version\":{},\"protocol\":1,\"os\":{},\"arch\":{},\"privileged\":{},\"ops\":[{}]}}",
                json_str(&i.version), json_str(&i.os), json_str(&i.arch), i.privileged, ops.join(",")),
                200))
        }
        "/exec" => {
            let (sh, argv, cwd, env) = parse_exec_body(body)?;
            let r = evio_evrp::exec(&sh, &argv, &cwd, &env, timeout_secs)?;
            let mut out = r.stdout;
            out.extend_from_slice(&r.stderr);
            Ok((String::from_utf8_lossy(&out).into_owned(), r.code))
        }
        "/shutdown" => { evio_evrp::shutdown(0)?; Ok((r#"{"shutting_down":true}"#.to_string(), 200)) }
        "/list" => {
            let v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let dir = v.get("path").and_then(|x| x.as_str()).unwrap_or("/");
            let names = evio_evrp::list_dir(dir)?;
            Ok((serde_json::json!({ "path": dir, "entries": names }).to_string(), 200))
        }
        "/get" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("get body is not JSON: {e}"))?;
            let path = v.get("path").and_then(|x| x.as_str())
                .ok_or_else(|| "get needs path".to_string())?;
            let data = evio_evrp::read_file(path)?;
            Ok((serde_json::json!({ "path": path, "size": data.len(), "data_b64": base64(&data) }).to_string(), 200))
        }
        "/put" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("put body is not JSON: {e}"))?;
            let path = v.get("path").and_then(|x| x.as_str())
                .ok_or_else(|| "put needs path".to_string())?;
            let data = if let Some(b64) = v.get("data_b64").and_then(|x| x.as_str()) {
                base64_decode(b64).ok_or_else(|| "put data_b64 is invalid".to_string())?
            } else if let Some(text) = v.get("text").and_then(|x| x.as_str()) {
                text.as_bytes().to_vec()
            } else {
                return Err("put needs data_b64 or text".into());
            };
            let n = evio_evrp::write_file(path, &data)?;
            Ok((serde_json::json!({ "path": path, "written": n }).to_string(), 200))
        }
        "/rm" | "/delete" => {
            let v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let path = v.get("path").and_then(|x| x.as_str())
                .ok_or_else(|| "rm needs path".to_string())?;
            evio_evrp::delete_file(path)?;
            Ok((r#"{"deleted":true}"#.to_string(), 200))
        }
        "/set_display" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("set_display body is not JSON: {e}"))?;
            let w = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let h = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            if w == 0 || h == 0 {
                return Err("set_display needs width and height".into());
            }
            evio_evrp::set_display(w, h)?;
            Ok((r#"{"ok":true}"#.to_string(), 200))
        }
        "/gpu_fps" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("gpu_fps body is not JSON: {e}"))?;
            let fps = v.get("fps").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            evio_evrp::gpu_fps(fps)?;
            Ok((serde_json::json!({"ok":true,"fps":fps}).to_string(), 200))
        }
        "/display_add" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("display_add body is not JSON: {e}"))?;
            let scanout = v.get("scanout").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let w = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let h = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            if w == 0 || h == 0 {
                return Err("display_add needs width and height".into());
            }
            evio_evrp::display_add(scanout, w, h)?;
            Ok((serde_json::json!({"ok":true,"scanout":scanout,"width":w,"height":h}).to_string(), 200))
        }
        "/display_remove" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("display_remove body is not JSON: {e}"))?;
            let scanout = v.get("scanout").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            evio_evrp::display_remove(scanout)?;
            Ok((serde_json::json!({"ok":true,"scanout":scanout}).to_string(), 200))
        }
        "/snd_params" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("snd_params body is not JSON: {e}"))?;
            let rate = v.get("rate").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let bits = v.get("bits").and_then(|x| x.as_u64()).unwrap_or(16) as u32;
            let channels = v.get("channels").and_then(|x| x.as_u64()).unwrap_or(2) as u32;
            evio_evrp::snd_params(rate, bits, channels)?;
            Ok((serde_json::json!({"ok":true,"rate":rate,"bits":bits,"channels":channels}).to_string(), 200))
        }
        "/input_rate" => {
            let v: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("input_rate body is not JSON: {e}"))?;
            let hz = v.get("hz").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            evio_evrp::input_rate(hz)?;
            Ok((serde_json::json!({"ok":true,"hz":hz}).to_string(), 200))
        }
        other => Err(format!(
            "`agent` does not serve {other} over evio-channel; it serves /healthz, /info, /exec, /shutdown, /set_display, /gpu_fps, /display_add, /display_remove, /snd_params, /input_rate, /list, /get, /put, /rm")),
    }
}

#[cfg(not(feature = "dev-evio"))]
pub(crate) fn evio_agent_dispatch(_path: &str, _body: &str, _timeout_secs: u64) -> Result<(String, i32), String> {
    Err("this build lacks the dev-evio feature (evio-channel EVRP)".into())
}

/// Parse an `/exec` body: `{"sh":"..."}` or `{"argv":["prog",...]}` (exactly one), plus
/// optional `cwd` and `env` (array of `"K=V"` strings or an object).
pub(crate) fn parse_exec_body(body: &str) -> Result<(String, Vec<String>, String, Vec<String>), String> {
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
    let cwd = v
        .get("cwd")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    let env: Vec<String> = match v.get("env") {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        Some(serde_json::Value::Object(o)) => o
            .iter()
            .map(|(k, val)| format!("{k}={}", val.as_str().unwrap_or("")))
            .collect(),
        _ => Vec::new(),
    };
    if sh.is_empty() && argv.is_empty() {
        return Err("`/exec` needs `sh` or `argv`".into());
    }
    Ok((sh, argv, cwd, env))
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

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'\n' && c != b'\r').collect();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = val(bytes[i])?;
        let b = val(bytes[i + 1])?;
        let c = if bytes[i + 2] == b'=' { 0 } else { val(bytes[i + 2])? };
        let d = if bytes[i + 3] == b'=' { 0 } else { val(bytes[i + 3])? };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((n >> 16) as u8);
        if bytes[i + 2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if bytes[i + 3] != b'=' {
            out.push(n as u8);
        }
        i += 4;
    }
    Some(out)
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

