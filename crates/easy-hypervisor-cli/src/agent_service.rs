//! Shared JSON/IPC helpers for the daemon: the JSON string escaper and EHYP-IPC/1 socket client.
//!
//! The per-VM guest control plane no longer uses a reverse-agent TCP channel: the HTTP `agent`
//! command is served over the evio-channel EVRP bridge (`easy_hypervisor_vmm::evio_evrp`). This
//! module keeps only the transport-agnostic helpers the leader/supervisor/child sockets share.

/// Leader-side client: send one request to a VM child's unix socket with the unified IPC framing
/// (`EHYP-IPC/1 <id> <op> <len>`) and return the reply payload (a JSON string, as before).
pub(crate) fn request_via_socket(sock_path: &str, req: &serde_json::Value) -> Result<String, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let timeout = req
        .get("timeout_sec")
        .and_then(|v| v.as_u64())
        .map(|s| std::time::Duration::from_secs(s + 15));
    let reply = crate::ipc::call(sock_path, "agent", payload, timeout)?;
    Ok(reply.payload_str().trim().to_string())
}

/// JSON-string escaper for error replies assembled by the leader/supervisor/child control sockets.
pub(crate) fn json_str_pub(s: &str) -> String {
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
