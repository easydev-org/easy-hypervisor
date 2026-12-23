#[cfg(unix)]
mod imp {
    //! Process supervision for a VM child (`easy-hypervisor run`): the leader stays resident and owns
    //! the control socket (`supervise.sock`: state / stop / restart / agent), keeps the child alive
    //! across crashes (bounded restarts with backoff), and implements hot restart (snapshot → kill →
    //! respawn with `--restore`).
    //!
    //! Two entry points share the same implementation:
    //!   * `run_blocking` — the standalone `ehyp supervise` subcommand (supervisor + child = 2 procs);
    //!   * `spawn` — used by `serve --fork` and `serve --multi` to run the supervisor in a thread of
    //!     the leader process. The leader then forks `run` directly (leader → run = 2 procs instead of
    //!     leader → supervise → run = 3), while keeping the same control socket and fault isolation.

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use easy_hypervisor_config::MachineConfig;

    /// Shared, lock-protected supervision state (read/written by the control socket thread).
    #[derive(Clone)]
    pub(crate) struct SupState {
        pub child_pid: Option<u32>,
        pub restarts: u32,
        pub max_restarts: u32,
        pub crashed_total: u32,
        /// "starting" | "running" | "restarting" | "stopped" | "halted"
        pub phase: &'static str,
        /// Bumped by the control API's `restart` command.
        pub wants_restart: bool,
    }

    pub(crate) struct Options {
        pub config_path: String,
        /// Control socket path; default `<work_dir>/supervise.sock`.
        pub sock_path: Option<String>,
        pub max_restarts: u32,
        pub agent_listen: Option<String>,
        pub agent_token: String,
    }

    /// Handles to a supervisor running in a leader thread (`spawn`).
    pub(crate) struct Handle {
        /// Current child (`run`) pid; 0 when no child is alive. Updated by the supervision loop.
        pub pid: Arc<AtomicU32>,
        /// Request the supervisor to stop and remove its control socket.
        pub stop: Arc<AtomicBool>,
    }
    impl Handle {
        /// Stop the supervisor and its child. Used when a multi-VM slot is stopped or the leader exits.
        pub(crate) fn shutdown(&self) {
            self.stop.store(true, Ordering::SeqCst);
            let p = self.pid.load(Ordering::SeqCst);
            if p != 0 {
                // SAFETY: p was recorded from a child we spawned; SIGTERM asks the child to stop cleanly.
                unsafe { libc::kill(p as libc::pid_t, libc::SIGTERM); }
            }
        }
    }

    pub(crate) struct Shared {
        pub(crate) state: Arc<Mutex<SupState>>,
        stop: Arc<AtomicBool>,
        pid: Arc<AtomicU32>,
        hot_ready: Arc<AtomicBool>,
        pub(crate) run_sock: String,
        pub(crate) hot_snap: String,
        config_path: String,
        agent_listen: Option<String>,
        agent_token: String,
    }

    /// Standalone `ehyp supervise`: bind the control socket, then run the supervision loop on the
    /// calling thread (the process exits when the loop ends).
    pub(crate) fn run_blocking(opts: Options) -> anyhow::Result<()> {
        let (shared, path) = setup(opts)?;
        let exe = std::env::current_exe()?;
        run_loop(shared, path, exe);
        Ok(())
    }

    /// Leader-thread mode (`serve --fork` / `serve --multi`): bind the control socket synchronously so
    /// clients can connect immediately, then run the supervision loop on a background thread.
    pub(crate) fn spawn(opts: Options) -> anyhow::Result<Handle> {
        let (shared, path) = setup(opts)?;
        let pid = shared.pid.clone();
        let stop = shared.stop.clone();
        let exe = std::env::current_exe()?;
        std::thread::Builder::new()
            .name("ehyp-supervisor".into())
            .spawn(move || run_loop(shared, path, exe))
            .map_err(|e| anyhow::anyhow!("supervisor thread spawn: {e}"))?;
        Ok(Handle { pid, stop })
    }

    /// Validate the config, compute the per-VM socket paths, bind the control socket (EHYP-IPC/1) and
    /// return the shared state for the supervision loop.
    pub(crate) fn setup(opts: Options) -> anyhow::Result<(Shared, String)> {
        let cfg = MachineConfig::from_toml(&std::fs::read_to_string(&opts.config_path)?)?;
        // Validate the VM-side flag combinations up front so the leader fails fast before spawning.
        easy_hypervisor_vmm::control::install_signal_handlers(&std::sync::Arc::new(easy_hypervisor_vmm::VmContext::new()));
        let wd = cfg.work_dir.trim_end_matches('/').to_string();
        let sock = opts
            .sock_path
            .unwrap_or_else(|| format!("{wd}/supervise.sock"));
        let run_sock = format!("{wd}/run.sock");
        let hot_snap = format!("{wd}/hot.snap");
        let agent_sock = format!("{wd}/agent.sock");
        let _ = std::fs::remove_file(&sock);
        if let Some(d) = std::path::Path::new(&sock).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let state = Arc::new(Mutex::new(SupState {
            child_pid: None,
            restarts: 0,
            max_restarts: opts.max_restarts,
            crashed_total: 0,
            phase: "starting",
            wants_restart: false,
        }));
        let shared = Shared {
            state: state.clone(),
            stop: Arc::new(AtomicBool::new(false)),
            pid: Arc::new(AtomicU32::new(0)),
            hot_ready: Arc::new(AtomicBool::new(false)),
            run_sock: run_sock.clone(),
            hot_snap: hot_snap.clone(),
            config_path: opts.config_path.clone(),
            agent_listen: opts.agent_listen.clone(),
            agent_token: opts.agent_token.clone(),
        };
        tracing::info!(
            sock = %sock,
            "supervise: control socket listening (EHYP-IPC/1: state|stop|restart|agent)"
        );
        let state_i = state.clone();
        let stop_i = shared.stop.clone();
        let pid_i = shared.pid.clone();
        let hot_ready_i = shared.hot_ready.clone();
        let run_sock_i = run_sock.clone();
        let hot_snap_i = hot_snap.clone();
        let agent_sock_i = agent_sock.clone();
        crate::ipc::serve(&sock, move |fr| {
            let parsed = serde_json::from_slice::<serde_json::Value>(&fr.payload).ok();
            let last_req = parsed.clone().unwrap_or(serde_json::Value::Null);
            let cmd = parsed
                .as_ref()
                .and_then(|v| v.get("command").and_then(|c| c.as_str()).map(|s| s.to_string()))
                .unwrap_or_default();
            let reply = match cmd.as_str() {
                "state" => {
                    let g = state_i.lock().unwrap_or_else(|e| e.into_inner());
                    format!(
                        "{{\"ok\":true,\"phase\":\"{}\",\"child_pid\":{},\"restarts\":{},\"max_restarts\":{},\"crashed_total\":{}}}",
                        g.phase, g.child_pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
                        g.restarts, g.max_restarts, g.crashed_total
                    )
                }
                "restart" => {
                    // Hot restart: ask the child to snapshot (RAM + vCPUs + device state), then kill
                    // it; the supervision loop respawns with `--restore <hot_snap>` and the guest
                    // continues from the paused point instead of cold-booting.
                    let mut hot = false;
                    let payload = serde_json::json!({"command":"snapshot","path": hot_snap_i}).to_string();
                    if let Ok(reply) = crate::ipc::call(&run_sock_i, "snapshot", payload.into_bytes(), Some(std::time::Duration::from_secs(20))) {
                        hot = serde_json::from_slice::<serde_json::Value>(&reply.payload)
                            .ok()
                            .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                            .unwrap_or(false);
                    }
                    if hot {
                        hot_ready_i.store(true, Ordering::SeqCst);
                        tracing::info!(snapshot = %hot_snap_i, "supervise: hot restart snapshot saved");
                    } else {
                        tracing::warn!("supervise: hot snapshot failed; restart will be cold");
                    }
                    let mut g = state_i.lock().unwrap_or_else(|e| e.into_inner());
                    g.wants_restart = true;
                    let p = g.child_pid;
                    drop(g);
                    // Also honour a caller that only kills the child: record a restart request.
                    let _ = &pid_i;
                    if let Some(pid) = p {
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL); }
                    }
                    format!("{{\"ok\":true,\"action\":\"restart\",\"hot\":{hot}}}")
                }
                "stop" => {
                    let mut g = state_i.lock().unwrap_or_else(|e| e.into_inner());
                    g.phase = "stopped";
                    let p = g.child_pid;
                    drop(g);
                    if let Some(pid) = p {
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); }
                    }
                    stop_i.store(true, Ordering::SeqCst);
                    easy_hypervisor_vmm::control::mark_process_shutdown();
                    "{\"ok\":true,\"action\":\"stop\"}".to_string()
                }
                "agent" => {
                    match crate::agent_service::request_via_socket(&agent_sock_i, &serde_json::json!({
                        "op": last_req.get("op").cloned().unwrap_or(serde_json::Value::Null),
                        "sh": last_req.get("sh").cloned().unwrap_or(serde_json::Value::Null),
                        "argv": last_req.get("argv").cloned().unwrap_or(serde_json::Value::Null),
                        "timeout_sec": last_req.get("timeout_sec").cloned().unwrap_or(serde_json::Value::Null),
                    })) {
                        Ok(r) => r,
                        Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e)),
                    }
                }
                other => format!("{{\"ok\":false,\"error\":\"unknown command {}\"}}", other),
            };
            let ok = serde_json::from_str::<serde_json::Value>(&reply)
                .ok()
                .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            (ok, reply.into_bytes())
        })?;
        Ok((shared, sock))
    }

    fn run_loop(shared: Shared, sock: String, exe: PathBuf) {
        let Shared {
            state,
            stop,
            pid,
            hot_ready,
            run_sock,
            hot_snap,
            config_path: path,
            agent_listen,
            agent_token,
        } = shared;

        // Supervision loop: (re)spawn the child, wait; relaunch on crash up to max_restarts.
        let mut backoff_ms: u64 = 100;
        loop {
            if stop.load(Ordering::SeqCst) || easy_hypervisor_vmm::control::process_shutdown() {
                tracing::info!("supervise: shutdown requested");
                break;
            }
            {
                let g = state.lock().unwrap_or_else(|e| e.into_inner());
                if g.phase == "stopped" {
                    break;
                }
            }
            let mut cmd = std::process::Command::new(&exe);
            cmd.arg("run").arg("--config").arg(&path);
            cmd.arg("--ctrl-sock").arg(&run_sock);
            if hot_ready.swap(false, Ordering::SeqCst) {
                cmd.arg("--restore").arg(&hot_snap);
                tracing::info!(snapshot = %hot_snap, "supervise: respawning VM with snapshot restore (hot restart)");
            }
            // The VM child (data plane) owns the agent channel: hand it the guest-facing listen address.
            if let Some(al) = &agent_listen {
                cmd.arg("--agent-listen").arg(al);
                if !agent_token.is_empty() {
                    cmd.arg("--agent-token").arg(&agent_token);
                }
            }
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(err = %e, "supervise: spawn VM child failed; retrying");
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
            };
            let cpid = child.id();
            pid.store(cpid, Ordering::SeqCst);
            {
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.child_pid = Some(cpid);
                g.phase = "running";
            }
            tracing::info!(child_pid = cpid, "supervise: VM child running");

            // Wait for the child to exit (polling also watches the stop flag).
            let status = loop {
                if stop.load(Ordering::SeqCst) || easy_hypervisor_vmm::control::process_shutdown() {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                    Err(e) => {
                        tracing::warn!(err = %e, "supervise: try_wait failed");
                        break Some(std::process::ExitStatus::default());
                    }
                }
            };
            pid.store(0, Ordering::SeqCst);
            {
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.child_pid = None;
            }
            let Some(status) = status else { break }; // stop path
            if stop.load(Ordering::SeqCst) || easy_hypervisor_vmm::control::process_shutdown() {
                break;
            }

            // Guest halt (exit 0) vs crash (non-zero / signal).
            if status.success() {
                tracing::info!(child_pid = cpid, "supervise: VM child halted cleanly; not restarting");
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.phase = "halted";
                drop(g);
                // Stay resident but idle until stop, so `state` still answers.
                while !(stop.load(Ordering::SeqCst) || easy_hypervisor_vmm::control::process_shutdown()) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                break;
            }

            // Crash: fault isolated — leader alive. Relaunch with backoff up to max_restarts.
            let (restarts, maxr) = {
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.crashed_total += 1;
                g.wants_restart = false;
                g.restarts += 1;
                g.phase = "restarting";
                (g.restarts, g.max_restarts)
            };
            tracing::error!(child_pid = cpid, ?status, restarts, maxr, "supervise: VM child CRASHED (fault isolated); restarting");
            if restarts > maxr {
                tracing::error!("supervise: exceeded --max-restarts ({maxr}); staying resident (control API still alive)");
                let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
                g.phase = "stopped";
                drop(g);
                while !(stop.load(Ordering::SeqCst) || easy_hypervisor_vmm::control::process_shutdown()) {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms * 2).min(2000); // exponential backoff, cap 2s
        }
        let _ = std::fs::remove_file(&sock);
    }
}
#[cfg(unix)]
pub(crate) use imp::{Handle, Options, run_blocking, spawn};

/// Windows: process supervision over Unix control sockets is not implemented. The stub keeps the
/// CLI shape so `run`/`serve` (in-process VM) compile and work.
#[cfg(not(unix))]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(not(unix))]
use std::sync::Arc;

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) struct Options {
    pub config_path: String,
    pub sock_path: Option<String>,
    pub max_restarts: u32,
    pub agent_listen: Option<String>,
    pub agent_token: String,
}
#[cfg(not(unix))]
pub(crate) struct Handle {
    pub pid: Arc<AtomicU32>,
    pub stop: Arc<AtomicBool>,
}
#[cfg(not(unix))]
impl Handle {
    pub(crate) fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}
#[cfg(not(unix))]
pub(crate) fn run_blocking(_opts: Options) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("supervise requires Unix control sockets (EHYP-IPC/1); run the VM with `ehyp run --config ...` on Windows"))
}
#[cfg(not(unix))]
pub(crate) fn spawn(_opts: Options) -> anyhow::Result<Handle> {
    Err(anyhow::anyhow!("supervise requires Unix control sockets (EHYP-IPC/1); not available on Windows"))
}
#[cfg(all(test, unix))]
mod tests {
    use super::imp::*;
    use super::*;

    /// The paths follow the work_dir convention (supervise.sock / run.sock / hot.snap).
    #[test]
    fn setup_binds_control_socket_in_work_dir() {
        let dir = std::env::temp_dir().join(format!("ehyp-sup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Minimal valid microvm config (no kernel needed until the child starts).
        let cfg = format!(
            "machine = \"microvm\"\nwork_dir = \"{}\"\nserial_log = \"{}/s.log\"\nkernel = \"/nonexistent\"\n",
            dir.display(), dir.display()
        );
        let cfg_path = dir.join("m.toml");
        std::fs::write(&cfg_path, cfg).unwrap();
        // `setup` only validates config + binds the socket; it spawns nothing.
        let (shared, sock) = setup(Options {
            config_path: cfg_path.to_string_lossy().into_owned(),
            sock_path: None,
            max_restarts: 2,
            agent_listen: None,
            agent_token: String::new(),
        })
        .unwrap();
        assert!(std::path::Path::new(&sock).exists(), "control socket bound");
        assert_eq!(sock, format!("{}/supervise.sock", dir.display()));
        assert_eq!(shared.run_sock, format!("{}/run.sock", dir.display()));
        assert_eq!(shared.hot_snap, format!("{}/hot.snap", dir.display()));
        // state replies over the unified IPC frame with the initial phase.
        let reply = crate::ipc::call(&sock, "state", br#"{"command":"state"}"#.to_vec(), Some(std::time::Duration::from_secs(2))).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&reply.payload).unwrap();
        assert_eq!(v["phase"], "starting");
        assert_eq!(v["max_restarts"], 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
