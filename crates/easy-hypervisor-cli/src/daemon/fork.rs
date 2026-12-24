//! Fork / multi-VM dispatch for the daemon: relay VM commands to isolated child processes over their
//! unix sockets. The daemon stays alive regardless of child health (fault isolation), returning the
//! same JSON shapes as the in-process path. Split out of daemon.rs to stay under the file-size budget.

use std::sync::Arc;

use crate::daemon::{multi_base, multi_map, translate_launch, ForkBackend};
use easy_hypervisor_config::MachineConfig;
use super::wire::err_json;

/// Fork-mode dispatch: relay VM commands to the isolated child process over its unix sockets.
/// The daemon stays alive regardless of child health (fault isolation). Returns the SAME JSON shapes
/// the in-process path returns, so clients (and the 7-OS sweep) can't tell the difference.
/// Multi-VM dispatch: one leader, N isolated VM children keyed by `vm_id`.
pub(crate) fn dispatch_multi(cmd: &str, req: &serde_json::Value) -> String {
    let map = match multi_map() {
        Some(m) => m,
        None => return err_json("multi mode not enabled"),
    };
    let vm_id = req.get("vm_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    match cmd {
        "ping" => "{\"ok\":true,\"pong\":true}".to_string(),
        "launch" => multi_launch(&map, &vm_id, req),
        "list" => {
            let g = map.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = g.keys().map(|k| format!("\"{}\"", k)).collect();
            format!("{{\"ok\":true,\"vms\":[{}]}}", ids.join(","))
        }
        "state" | "status" => {
            if vm_id.is_empty() {
                // Summary of all VMs.
                let g = map.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<String> = g.iter().map(|(id, fb)| {
                    let pid = fb.handle.pid.load(std::sync::atomic::Ordering::SeqCst);
                    let running = pid != 0;
                    format!("{{\"vm_id\":\"{}\",\"pid\":{},\"running\":{}}}", id, pid, running)
                }).collect();
                return format!("{{\"ok\":true,\"count\":{},\"vms\":[{}]}}", entries.len(), entries.join(","));
            }
            let fb = {
                let g = map.lock().unwrap_or_else(|e| e.into_inner());
                match g.get(&vm_id) { Some(f) => f.clone(), None => return err_json(&format!("no such vm_id {vm_id}")) }
            };
            relay_state(&fb, &vm_id)
        }
        "stop" | "shutdown" | "destroy" => {
            let fb = {
                let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
                match g.remove(&vm_id) { Some(f) => f, None => return err_json(&format!("no such vm_id {vm_id}")) }
            };
            let r = crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"stop"}));
            fb.handle.shutdown();
            match r { Ok(_) => format!("{{\"ok\":true,\"stopped\":\"{vm_id}\"}}"), Err(_) => format!("{{\"ok\":true,\"stopped\":\"{vm_id}\"}}") }
        }
        "agent" | "qga" => {
            let fb = {
                let g = map.lock().unwrap_or_else(|e| e.into_inner());
                match g.get(&vm_id) { Some(f) => f.clone(), None => return err_json(&format!("no such vm_id {vm_id}")) }
            };
            relay_agent(&fb, req)
        }
        "restart" => {
            let fb = {
                let g = map.lock().unwrap_or_else(|e| e.into_inner());
                match g.get(&vm_id) { Some(f) => f.clone(), None => return err_json(&format!("no such vm_id {vm_id}")) }
            };
            match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"restart"})) {
                Ok(r) => r.trim().to_string(),
                Err(e) => err_json(&format!("vm {vm_id} supervise socket: {e}")),
            }
        }
        "inspect" => {
            if vm_id.is_empty() {
                return err_json("inspect needs vm_id");
            }
            let fb = {
                let g = map.lock().unwrap_or_else(|e| e.into_inner());
                match g.get(&vm_id) { Some(f) => f.clone(), None => return err_json(&format!("no such vm_id {vm_id}")) }
            };
            match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"inspect"})) {
                Ok(r) => r.trim().to_string(),
                Err(e) => err_json(&format!("vm {vm_id} supervise socket: {e}")),
            }
        }
        other => err_json(&format!(
            "command '{}' is not available in --multi mode; it needs the in-process VM. \
             --multi supports: ping, launch, list, state, inspect, stop, restart, agent",
            other
        )),
    }
}

pub(crate) fn relay_state(fb: &ForkBackend, vm_id: &str) -> String {
    match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"state"})) {
        Ok(line) => {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
            let phase = v.get("phase").and_then(|x| x.as_str()).unwrap_or("");
            let running = matches!(phase, "running" | "restarting");
            let status = if running { "running" } else { "not_started" };
            format!(
                "{{\"ok\":true,\"vm_id\":\"{}\",\"state\":{{\"status\":\"{}\",\"qemu\":{{\"running\":{}}},\"child_pid\":{},\"restarts\":{}}}}}",
                vm_id, status, running,
                v.get("child_pid").cloned().unwrap_or(serde_json::Value::Null),
                v.get("restarts").cloned().unwrap_or(serde_json::Value::Null))
        }
        Err(e) => err_json(&format!("vm {vm_id} supervise socket: {e}")),
    }
}

pub(crate) fn relay_agent(fb: &ForkBackend, req: &serde_json::Value) -> String {
    let body = req.get("agent_body").and_then(|b| b.as_str())
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
    let relay = serde_json::json!({
        "op": fork_agent_op(req),
        "sh": body.as_ref().and_then(|v| v.get("sh").cloned()).unwrap_or(serde_json::Value::Null),
        "argv": body.as_ref().and_then(|v| v.get("argv").cloned()).unwrap_or(serde_json::Value::Null),
        "timeout_sec": req.get("timeout_sec").cloned().unwrap_or(serde_json::Value::Null),
    });
    // Route through the supervisor's `agent` command rather than connecting to fb.agent_sock
    // directly: on Windows the supervisor hands the child a fresh loopback port per spawn, so the
    // derived fb.agent_sock port is not the live one; the supervisor always knows the current
    // child's data-plane endpoint.
    let mut via_ctrl = relay.clone();
    if let Some(obj) = via_ctrl.as_object_mut() {
        obj.insert("command".into(), serde_json::json!("agent"));
    }
    match crate::agent_service::request_via_socket(&fb.ctrl_sock, &via_ctrl) {
        Ok(r) => r,
        Err(e) => err_json(&format!("agent relay via supervise: {e}")),
    }
}

/// Spawn a NEW isolated VM child for `vm_id` (multi mode). Per-VM work dir keeps sockets separate.
pub(crate) fn multi_launch(map: &Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>, vm_id: &str, req: &serde_json::Value) -> String {
    if vm_id.is_empty() {
        return err_json("launch in multi mode needs vm_id");
    }
    {
        let g = map.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains_key(vm_id) {
            return err_json(&format!("vm_id {vm_id} already exists; stop it first"));
        }
    }
    // Build a per-VM config TOML. Keep the caller's config but force a distinct work_dir + serial_log.
    let base = format!("{}/{}", multi_base(), vm_id);
    let _ = std::fs::create_dir_all(&base);
    let mut cfg = match req.get("config").and_then(|v| v.as_str()) {
        Some(t) => match MachineConfig::from_toml(t) {
            Ok(c) => c,
            Err(e) => return err_json(&format!("bad config: {e}")),
        },
        None => match translate_launch(req) {
            Ok(c) => c,
            Err(e) => return err_json(&e),
        },
    };
    // Distinct per-VM work dir + serial log so sockets/logs never collide across VMs.
    cfg.work_dir = base.clone();
    cfg.serial_log = Some(format!("{base}/console.log"));
    // Per-VM reverse-agent ingress: each VM child binds its OWN endpoint (`<base>/ingress.sock`
    // on Unix, `tcp:127.0.0.1:<port>` on Windows where the config validator rejects unix: targets;
    // adopted as the multi-session AgentListener) and its slirp forwarder delivers guest
    // 10.0.2.2:47590 there. This is the control-daemon split: no shared host port 47590, so any
    // number of VMs can run concurrently and each keeps its own guest session. Unless the caller
    // explicitly supplied [agent] forward, override it with this per-VM endpoint.
    let ingress = crate::ipc::workdir_endpoint(&base, "ingress.sock");
    let ingress_listen = if let Some(rest) = ingress.strip_prefix("tcp:") {
        // AgentListener::bind wants a bare `host:port`, while the config forward spec uses `tcp:`.
        rest.to_string()
    } else {
        format!("unix:{ingress}")
    };
    if req.get("config").is_none() || cfg.agent.forward == easy_hypervisor_config::AgentConfig::default().forward {
        cfg.agent.forward = if ingress.starts_with("tcp:") {
            ingress.clone()
        } else {
            format!("unix:{ingress}")
        };
    }
    let toml = match cfg.to_toml() {
        Ok(t) => t,
        Err(e) => return err_json(&format!("serialize config: {e}")),
    };
    let cfg_path = format!("{base}/machine.toml");
    if let Err(e) = std::fs::write(&cfg_path, &toml) {
        return err_json(&format!("write config: {e}"));
    }
    // The VM child owns its per-VM unix ingress (multi-session AgentListener); the config's
    // [agent] forward is already set to that socket so the guest's 10.0.2.2:47590 reaches it.
    let agent_listen = match req.get("agent_listen").and_then(|v| v.as_str()) {
        // Explicit override for remote/cross-host setups (e.g. tcp:0.0.0.0:47590).
        Some(al) => al.replace("{vm_id}", vm_id),
        None => ingress_listen,
    };
    // Leader-thread supervision: the leader forks `run` directly (leader -> run) instead of
    // leader -> supervise -> run, so each VM costs one fewer process while keeping fault isolation.
    match crate::supervisor::spawn(crate::supervisor::Options {
        config_path: cfg_path.clone(),
        sock_path: Some(crate::ipc::workdir_endpoint(&base, "supervise.sock")),
        max_restarts: 5,
        agent_listen: Some(agent_listen),
        agent_token: String::new(),
    }) {
        Ok(handle) => {
            let fb = std::sync::Arc::new(ForkBackend {
                agent_sock: crate::ipc::workdir_endpoint(&base, "agent.sock"),
                ctrl_sock: crate::ipc::workdir_endpoint(&base, "supervise.sock"),
                handle,
            });
            map.lock().unwrap_or_else(|e| e.into_inner()).insert(vm_id.to_string(), fb);
            format!("{{\"ok\":true,\"launched\":true,\"vm_id\":\"{vm_id}\"}}")
        }
        Err(e) => err_json(&format!("spawn vm {vm_id}: {e}")),
    }
}

pub(crate) fn dispatch_fork(fb: &ForkBackend, cmd: &str, req: &serde_json::Value) -> String {
    match cmd {
        "ping" => "{\"ok\":true,\"pong\":true}".to_string(),
        "state" | "status" => {
            // Ask the child supervisor for its phase; map to the same {status,qemu:{running}} shape.
            match crate::agent_service::request_via_socket(
                &fb.ctrl_sock,
                &serde_json::json!({"command":"state"}),
            ) {
                Ok(line) => {
                    let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                    let phase = v.get("phase").and_then(|x| x.as_str()).unwrap_or("");
                    let running = matches!(phase, "running" | "restarting");
                    let status = if running { "running" } else { "not_started" };
                    format!(
                        "{{\"ok\":true,\"state\":{{\"status\":\"{}\",\"qemu\":{{\"running\":{}}},\"child_pid\":{},\"restarts\":{}}}}}",
                        status,
                        running,
                        v.get("child_pid").cloned().unwrap_or(serde_json::Value::Null),
                        v.get("restarts").cloned().unwrap_or(serde_json::Value::Null)
                    )
                }
                Err(e) => err_json(&format!("supervise socket: {e}")),
            }
        }
        "stop" | "shutdown" | "destroy" => {
            // Ask the child supervisor to stop, and signal it so the child exits too.
            let r = crate::agent_service::request_via_socket(
                &fb.ctrl_sock,
                &serde_json::json!({"command":"stop"}),
            );
            fb.handle.shutdown();
            match r {
                Ok(_) => "{\"ok\":true}".to_string(),
                Err(e) => err_json(&format!("supervise socket: {e}")),
            }
        }
        "agent" | "qga" => {
            // Relay the agent request to the child's DATA-PLANE agent socket. Same op/sh/argv fields.
            relay_agent(fb, req)
        }
        "restart" => {
            // Ask the child supervisor to restart the VM (kill + relaunch); it auto-restarts on crash
            // already, this is the explicit ask.
            match crate::agent_service::request_via_socket(
                &fb.ctrl_sock,
                &serde_json::json!({"command":"restart"}),
            ) {
                Ok(r) => r.trim().to_string(),
                Err(e) => err_json(&format!("supervise socket: {e}")),
            }
        }
        "inspect" => match crate::agent_service::request_via_socket(
            &fb.ctrl_sock,
            &serde_json::json!({"command":"inspect"}),
        ) {
            Ok(r) => r.trim().to_string(),
            Err(e) => err_json(&format!("supervise socket: {e}")),
        },
        "launch" => err_json(
            "launch/replace is not supported in --fork mode; restart the daemon with the desired config",
        ),
        other => err_json(&format!(
            "command '{}' is not available in --fork mode; it needs the in-process VM (screenshot/input/pause/snapshot). \
             --fork supports: ping, state, inspect, stop, restart, agent",
            other
        )),
    }
}

/// Map the daemon agent path (`text`: /exec,/healthz,/info,/shutdown) to the data-plane `op` field.
pub(crate) fn fork_agent_op(req: &serde_json::Value) -> &'static str {
    let p = req.get("text").and_then(|v| v.as_str()).unwrap_or("/exec");
    match p.trim_start_matches('/') {
        "healthz" | "health" => "healthz",
        "info" => "info",
        "shutdown" => "shutdown",
        _ => "exec",
    }
}

