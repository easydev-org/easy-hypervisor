//! Isolated-VM leader dispatch for the daemon: `serve` (default mode) relays VM commands to
//! supervised `run` child processes over their unix sockets. The daemon stays alive regardless of
//! child health (fault isolation), returning the same JSON shapes as the in-process (`--standalone`)
//! path. Split out of daemon.rs to stay under the file-size budget.

use std::sync::Arc;

use crate::daemon::{multi_base, multi_map, translate_launch, ForkBackend, DEFAULT_VM_ID};
use easy_hypervisor_config::MachineConfig;
use super::wire::err_json;

/// Resolve which VM a command targets. An explicit `vm_id` wins; otherwise the single VM (or the
/// `default` VM from a startup `--config`) is used. Returns `None` when the choice is ambiguous or
/// when no VM matches.
pub(crate) fn resolve_vm(
    map: &Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>,
    req: &serde_json::Value,
) -> Result<(String, Arc<ForkBackend>), String> {
    let g = map.lock().unwrap_or_else(|e| e.into_inner());
    let explicit = req.get("vm_id").and_then(|v| v.as_str()).unwrap_or("");
    if !explicit.is_empty() {
        return match g.get(explicit) {
            Some(f) => Ok((explicit.to_string(), f.clone())),
            None => Err(format!("no such vm_id {explicit}")),
        };
    }
    if let Some(f) = g.get(DEFAULT_VM_ID) {
        return Ok((DEFAULT_VM_ID.to_string(), f.clone()));
    }
    match g.len() {
        1 => {
            let (id, f) = g.iter().next().unwrap();
            Ok((id.clone(), f.clone()))
        }
        0 => Err("no VM running (not started); POST launch first".to_string()),
        _ => Err("vm_id is required (multiple VMs running; POST list to see them)".to_string()),
    }
}

/// Isolated-leader dispatch: one leader, one or N supervised VM children keyed by `vm_id`.
pub(crate) fn dispatch_multi(cmd: &str, req: &serde_json::Value) -> String {
    let map = match multi_map() {
        Some(m) => m,
        None => return err_json("isolated leader mode not enabled"),
    };
    let vm_id = req.get("vm_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    match cmd {
        "ping" => "{\"ok\":true,\"pong\":true}".to_string(),
        "launch" => {
            // `launch` needs a vm_id; if one VM already exists (startup `--config`) and the caller
            // didn't pass one, target the default slot only when it is free? No: launching a new
            // VM is explicit — require vm_id, falling back to "default" when it is free.
            let id = if vm_id.is_empty() { DEFAULT_VM_ID.to_string() } else { vm_id };
            launch_from_request(&map, &id, req)
        }
        "list" => {
            let g = map.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = g.keys().map(|k| format!("\"{}\"", k)).collect();
            // Also expose `vms_info` with per-VM ctrl endpoint/auth (kept additive so existing
            // clients reading `vms` are unaffected).
            let infos: Vec<String> = g.iter().map(|(id, fb)| {
                let pid = fb.handle.pid.load(std::sync::atomic::Ordering::SeqCst);
                let ctrl = match &fb.ctrl_listen {
                    Some(a) => format!("\"{}\"", a),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"vm_id\":\"{}\",\"pid\":{},\"running\":{},\"ctrl\":{},\"ctrl_auth\":{}}}",
                    id, pid, pid != 0, ctrl, fb.ctrl_auth
                )
            }).collect();
            format!("{{\"ok\":true,\"vms\":[{}],\"vms_info\":[{}]}}", ids.join(","), infos.join(","))
        }
        "state" | "status" => {
            if !vm_id.is_empty() {
                return match resolve_vm(&map, req) {
                    Ok((id, fb)) => relay_state(&fb, &id),
                    Err(e) => err_json(&e),
                };
            }
            // No vm_id: the startup `default` VM (if present) or the single VM -> its state; zero
            // VMs -> not started; several VMs without a default -> summary list.
            let g = map.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_empty() {
                return format!(
                    "{{\"ok\":true,\"state\":{},\"count\":0,\"vms\":[]}}",
                    crate::daemon::state_absent_pub()
                );
            }
            let target = g.get(DEFAULT_VM_ID).cloned().map(|f| (DEFAULT_VM_ID.to_string(), f))
                .or_else(|| if g.len() == 1 {
                    g.iter().next().map(|(id, f)| (id.clone(), f.clone()))
                } else {
                    None
                });
            if let Some((id, fb)) = target {
                drop(g);
                return relay_state(&fb, &id);
            }
            let entries: Vec<String> = g.iter().map(|(id, fb)| {
                let pid = fb.handle.pid.load(std::sync::atomic::Ordering::SeqCst);
                let running = pid != 0;
                let ctrl = match &fb.ctrl_listen {
                    Some(a) => format!("\"{}\"", a),
                    None => "null".to_string(),
                };
                format!("{{\"vm_id\":\"{}\",\"pid\":{},\"running\":{},\"ctrl\":{},\"ctrl_auth\":{}}}", id, pid, running, ctrl, fb.ctrl_auth)
            }).collect();
            format!("{{\"ok\":true,\"count\":{},\"vms\":[{}]}}", entries.len(), entries.join(","))
        }
        "stop" | "shutdown" | "destroy" => {
            let (id, fb) = match resolve_vm(&map, req) {
                Ok(x) => x,
                Err(e) => return err_json(&e),
            };
            map.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            let r = crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"stop"}));
            fb.handle.shutdown();
            match r {
                Ok(_) => format!("{{\"ok\":true,\"stopped\":\"{id}\"}}"),
                Err(_) => format!("{{\"ok\":true,\"stopped\":\"{id}\"}}"),
            }
        }
        "agent" | "qga" => match resolve_vm(&map, req) {
            Ok((_, fb)) => relay_agent(&fb, req),
            Err(e) => err_json(&e),
        },
        "restart" => match resolve_vm(&map, req) {
            Ok((id, fb)) => {
                match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"restart"})) {
                    Ok(r) => r.trim().to_string(),
                    Err(e) => err_json(&format!("vm {id} supervise socket: {e}")),
                }
            }
            Err(e) => err_json(&e),
        },
        "inspect" => match resolve_vm(&map, req) {
            Ok((id, fb)) => {
                match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"inspect"})) {
                    Ok(r) => r.trim().to_string(),
                    Err(e) => err_json(&format!("vm {id} supervise socket: {e}")),
                }
            }
            Err(e) => err_json(&e),
        },
        // Any other VM command (screenshot/key/type/click/double/move/pause/resume/snapshot/restore/
        // hotplug/add_disk/hotunplug/remove_disk/balloon/mem/text/vhost_user_status/...) is relayed
        // to the target VM's supervisor, which forwards it to the child `run` control socket — the
        // same command surface as the in-process `--standalone` daemon.
        other => match resolve_vm(&map, req) {
            Ok((id, fb)) => {
                match crate::agent_service::request_via_socket(&fb.ctrl_sock, req) {
                    Ok(r) => r.trim().to_string(),
                    Err(e) => err_json(&format!("vm {id} supervise socket: {e}")),
                }
            }
            Err(e) => err_json(&format!("{e} (command '{other}')")),
        },
    }
}

pub(crate) fn relay_state(fb: &ForkBackend, vm_id: &str) -> String {
    match crate::agent_service::request_via_socket(&fb.ctrl_sock, &serde_json::json!({"command":"state"})) {
        Ok(line) => {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
            let phase = v.get("phase").and_then(|x| x.as_str()).unwrap_or("");
            let running = matches!(phase, "running" | "restarting");
            let status = if running { "running" } else { "not_started" };
            let ctrl = match &fb.ctrl_listen {
                Some(a) => format!("\"{}\"", a),
                None => "null".to_string(),
            };
            format!(
                "{{\"ok\":true,\"vm_id\":\"{}\",\"state\":{{\"status\":\"{}\",\"qemu\":{{\"running\":{}}},\"child_pid\":{},\"restarts\":{},\"ctrl\":{},\"ctrl_auth\":{}}}}}",
                vm_id, status, running,
                v.get("child_pid").cloned().unwrap_or(serde_json::Value::Null),
                v.get("restarts").cloned().unwrap_or(serde_json::Value::Null),
                ctrl, fb.ctrl_auth)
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

/// Where a launched VM's config comes from.
pub(crate) enum LaunchMode {
    /// A config-file VM: work_dir/serial_log from the file are honoured as-is; only a default
    /// `[agent] forward` is pointed at a per-VM ingress socket when no explicit `agent_listen` was
    /// given. The effective TOML is written to `<work_dir>/machine.toml` for the supervisor.
    StartupFile {
        agent_listen: Option<String>,
        agent_token: String,
        ctrl_listen: Option<String>,
        ctrl_token: String,
    },
}

/// Build a per-VM config + spawn its isolated child. `text` is the config TOML source.
pub(crate) fn launch_child(
    map: &Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>,
    vm_id: &str,
    text: &str,
    mode: LaunchMode,
) -> Result<(), String> {
    crate::daemon::validate_vm_id(vm_id)?;
    {
        let g = map.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains_key(vm_id) {
            return Err(format!("vm_id {vm_id} already exists; stop it first"));
        }
    }
    let mut cfg = MachineConfig::from_toml(text).map_err(|e| format!("bad config: {e}"))?;
    let (base, agent_listen, agent_token, ctrl_listen, ctrl_token) = match mode {
        LaunchMode::StartupFile { agent_listen, agent_token, ctrl_listen, ctrl_token } => {
            let base = cfg.work_dir.trim_end_matches(['/', '\\']).to_string();
            (base, agent_listen, agent_token, ctrl_listen, ctrl_token)
        }
    };
    let _ = std::fs::create_dir_all(&base);
    // Per-VM ehctrl endpoint. The effective endpoint comes from (in order): the launch request /
    // startup flag `ctrl_listen`, or `[display] ctrl` in the VM config. A config that shares one
    // fixed `[display] ctrl = "127.0.0.1:18080"` across several VMs would collide, so for any VM
    // other than the startup `default` one we derive a free loopback port for it; and the token
    // comes from `ctrl_token` or `[display] ctrl_token`. `None` keeps the child headless.
    let cfg_ctrl_token = cfg.display.as_ref().and_then(|d| d.ctrl_token.clone()).unwrap_or_default();
    let ctrl_token = if ctrl_token.is_empty() { cfg_ctrl_token } else { ctrl_token };
    let ctrl_listen = match ctrl_listen.or_else(|| cfg.display.as_ref().and_then(|d| d.ctrl.clone())) {
        Some(addr) if vm_id == DEFAULT_VM_ID => Some(addr),
        Some(_) => {
            // Derive a per-VM loopback port (EHYP_CTRL_BASE_PORT can pin the first port; we simply
            // ask the OS for a free one at launch time and the supervisor hands it to every child).
            let port = pick_free_port().or_else(|| derive_port(&base)).unwrap_or(18080);
            Some(format!("127.0.0.1:{port}"))
        }
        None => None,
    };
    // Per-VM reverse-agent ingress: each VM child binds its OWN endpoint (`<base>/ingress.sock`
    // on Unix, `tcp:127.0.0.1:<port>` on Windows where the config validator rejects unix: targets;
    // adopted as the multi-session AgentListener) and its slirp forwarder delivers guest
    // 10.0.2.2:47590 there. This is the control-daemon split: no shared host port 47590, so any
    // number of VMs can run concurrently and each keeps its own guest session. Unless the caller
    // explicitly supplied [agent] forward or `agent_listen`, override it with this per-VM endpoint.
    let ingress = crate::ipc::workdir_endpoint(&base, "ingress.sock");
    let ingress_listen = if let Some(rest) = ingress.strip_prefix("tcp:") {
        // AgentListener::bind wants a bare `host:port`, while the config forward spec uses `tcp:`.
        rest.to_string()
    } else {
        format!("unix:{ingress}")
    };
    let agent_listen = match agent_listen {
        // Explicit override for remote/cross-host setups (e.g. tcp:0.0.0.0:47590).
        Some(al) => al.replace("{vm_id}", vm_id),
        None => ingress_listen,
    };
    if cfg.agent.forward == easy_hypervisor_config::AgentConfig::default().forward {
        // The guest's slirp forwarder (10.0.2.2:47590) must target where the child's AgentService
        // actually listens. When an explicit `--agent-listen host:port` (or launch `agent_listen`)
        // is given the listener binds THAT address, not the per-VM ingress socket; pointing the
        // forward at ingress.sock made the guest's agent connect nowhere (MEASURED:
        // windows/windows-server2025 agent never connected under the default isolated leader
        // mode). Bind all-interfaces/loopback addresses are reached on 127.0.0.1:<port>.
        cfg.agent.forward = if let Some(rest) = agent_listen.strip_prefix("unix:") {
            format!("unix:{rest}")
        } else {
            match agent_listen.parse::<std::net::SocketAddr>() {
                Ok(a) => format!("tcp:127.0.0.1:{}", a.port()),
                Err(_) => format!("tcp:{agent_listen}"),
            }
        };
    }
    // The child's supervisor respawns from this file, so write the EFFECTIVE config (with the
    // per-VM agent forward) to the per-VM work_dir; the caller's original TOML is left untouched.
    let cfg_path = format!("{base}/machine.toml");
    std::fs::write(&cfg_path, cfg.to_toml().map_err(|e| format!("serialize config: {e}"))?)
        .map_err(|e| format!("write config {cfg_path}: {e}"))?;
    // Leader-thread supervision: the leader forks `run` directly (leader -> run) instead of
    // leader -> supervise -> run, so each VM costs one fewer process while keeping fault isolation.
    let ctrl_auth = !ctrl_token.is_empty();
    match crate::supervisor::spawn(crate::supervisor::Options {
        config_path: cfg_path.clone(),
        sock_path: Some(crate::ipc::workdir_endpoint(&base, "supervise.sock")),
        max_restarts: 5,
        agent_listen: Some(agent_listen),
        agent_token,
        ctrl_listen: ctrl_listen.clone(),
        ctrl_token,
    }) {
        Ok(handle) => {
            let fb = std::sync::Arc::new(ForkBackend {
                agent_sock: crate::ipc::workdir_endpoint(&base, "agent.sock"),
                ctrl_sock: crate::ipc::workdir_endpoint(&base, "supervise.sock"),
                handle,
                ctrl_listen,
                ctrl_auth,
            });
            map.lock().unwrap_or_else(|e| e.into_inner()).insert(vm_id.to_string(), fb);
            Ok(())
        }
        Err(e) => {
            // Roll back the effective config we just wrote so a failed launch leaves no partial
            // VM state behind; the vm_id was never inserted into the registry.
            let _ = std::fs::remove_file(&cfg_path);
            Err(format!("spawn vm {vm_id}: {e}"))
        }
    }
}

/// Spawn a NEW isolated VM child for `vm_id` from a `launch` API request. Per-VM work dir keeps
/// sockets/logs separate.
pub(crate) fn launch_from_request(
    map: &Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>,
    vm_id: &str,
    req: &serde_json::Value,
) -> String {
    if vm_id.is_empty() {
        return err_json("launch needs vm_id");
    }
    if let Err(e) = crate::daemon::validate_vm_id(vm_id) {
        return err_json(&e);
    }
    let base = format!("{}/{}", multi_base(), vm_id);
    let _ = std::fs::create_dir_all(&base);
    let text = match req.get("config").and_then(|v| v.as_str()) {
        Some(t) => t.to_string(),
        None => match translate_launch(req) {
            Ok(mut cfg) => {
                cfg.work_dir = base.clone();
                cfg.serial_log = Some(format!("{base}/console.log"));
                match cfg.to_toml() {
                    Ok(t) => t,
                    Err(e) => return err_json(&format!("serialize config: {e}")),
                }
            }
            Err(e) => return err_json(&e),
        },
    };
    // Inline configs keep caller-provided work_dir/serial_log unless they did not set them; the
    // caller's path is then remapped under the per-VM base so two VMs never collide.
    let text = match req.get("config").and_then(|v| v.as_str()) {
        Some(_) => match remap_inline_config(&text, &base) {
            Ok(t) => t,
            Err(e) => return err_json(&e),
        },
        None => text,
    };
    let agent_listen = req.get("agent_listen").and_then(|v| v.as_str()).map(|s| s.to_string());
    // Per-VM ehctrl endpoint: `ctrl_listen` / `ctrl_token` in the launch request, else `[display]
    // ctrl` in the VM's config (the child `run` resolves both; empty keeps the child headless).
    let ctrl_listen = req.get("ctrl_listen").and_then(|v| v.as_str()).map(|s| s.to_string());
    let ctrl_token = req.get("ctrl_token").and_then(|v| v.as_str()).unwrap_or("").to_string();
    match launch_child(
        map,
        vm_id,
        &text,
        LaunchMode::StartupFile {
            agent_listen,
            agent_token: String::new(),
            ctrl_listen,
            ctrl_token,
        },
    ) {
        Ok(()) => format!("{{\"ok\":true,\"launched\":true,\"vm_id\":\"{vm_id}\"}}"),
        Err(e) => err_json(&e),
    }
}

/// Remap an inline `launch` config under the per-VM base dir: `work_dir` -> base and the serial
/// log -> `<base>/console.log` (from_toml fills a default serial log under the old work_dir, so it
/// must be rewritten too or the guest's serial output lands outside the per-VM dir).
pub(crate) fn remap_inline_config(text: &str, base: &str) -> Result<String, String> {
    let mut cfg = MachineConfig::from_toml(text).map_err(|e| format!("bad config: {e}"))?;
    cfg.work_dir = base.to_string();
    cfg.serial_log = Some(format!("{base}/console.log"));
    cfg.to_toml().map_err(|e| format!("serialize config: {e}"))
}

/// Pick a currently-free loopback TCP port for a per-VM ehctrl listener.
fn pick_free_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok().map(|a| a.port())
}

/// Deterministic fallback port for a per-VM work dir (FNV-1a over the path, 18000..=28000).
fn derive_port(key: &str) -> Option<u16> {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Some(18000 + (h % 10000) as u16)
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_agent_listen_rewrites_forward_to_that_port() {
        // The guest dials 10.0.2.2:47590; when `--agent-listen 0.0.0.0:47590` is passed the child
        // binds that address, so the slirp forward must target 127.0.0.1:47590, not ingress.sock.
        let fwd = |al: &str| -> String {
            if let Some(rest) = al.strip_prefix("unix:") {
                format!("unix:{rest}")
            } else {
                match al.parse::<std::net::SocketAddr>() {
                    Ok(a) => format!("tcp:127.0.0.1:{}", a.port()),
                    Err(_) => format!("tcp:{al}"),
                }
            }
        };
        assert_eq!(fwd("0.0.0.0:47590"), "tcp:127.0.0.1:47590");
        assert_eq!(fwd("127.0.0.1:50000"), "tcp:127.0.0.1:50000");
        assert_eq!(fwd("unix:/tmp/x.sock"), "unix:/tmp/x.sock");
    }

    #[test]
    fn inline_launch_config_remaps_work_dir_and_serial_log() {
        let text = "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/caller/wd\"\n";
        let out = remap_inline_config(text, "/multi/vm1").unwrap();
        let cfg = MachineConfig::from_toml(&out).unwrap();
        assert_eq!(cfg.work_dir, "/multi/vm1");
        assert_eq!(cfg.serial_log.as_deref(), Some("/multi/vm1/console.log"));
    }
}
