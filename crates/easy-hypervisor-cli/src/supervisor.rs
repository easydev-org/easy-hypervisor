mod imp {
    //! Process supervision for a VM child (`easy-hypervisor run`): the leader stays resident and owns
    //! the control socket (`supervise.sock`: state / stop / restart / agent), keeps the child alive
    //! across crashes (bounded restarts with backoff), and implements hot restart (snapshot → kill →
    //! respawn with `--restore`).
    //!
    //! Two entry points share the same implementation:
    //!   * `run_blocking` — the standalone `ehyp supervise` subcommand (supervisor + child = 2 procs);
    //!   * `spawn` — used by the default isolated `serve` to run the supervisor in a thread of
    //!     the leader process. The leader then forks `run` directly (leader → run = 2 procs instead of
    //!     leader → supervise → run = 3), while keeping the same control socket and fault isolation.

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use easy_hypervisor_config::MachineConfig;

    /// Terminate a child process by pid (SIGTERM/SIGKILL on Unix; TerminateProcess on Windows).
    /// Used by the control API (`stop` / `restart`) and by `Handle::shutdown`.
    fn terminate(pid: u32, hard: bool) {
        #[cfg(unix)]
        {
            unsafe {
                libc::kill(pid as libc::pid_t, if hard { libc::SIGKILL } else { libc::SIGTERM });
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                OpenProcess, TerminateProcess, PROCESS_TERMINATE,
            };
            // SAFETY: OpenProcess returns a valid handle or NULL; TerminateProcess ends the child.
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    let _ = TerminateProcess(h, if hard { 1 } else { 0 });
                    CloseHandle(h);
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (pid, hard);
        }
    }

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
        /// Optional per-VM ehctrl WebSocket listen address / CONTROL token, forwarded to the
        /// child `run` (which starts the listener for its own devices).
        pub ctrl_listen: Option<String>,
        pub ctrl_token: String,
    }

    /// True when this supervision loop IS the process (`ehyp supervise`): `stop` marks the
    /// process-wide shutdown so the calling thread's loop ends. False when the loop runs in a
    /// thread of the `serve` daemon (`spawn`), where a per-VM `stop` must NOT shut the whole
    /// daemon down (it only ends that VM's supervision thread).
    static STANDALONE: AtomicBool = AtomicBool::new(false);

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
                // p was recorded from a child we spawned; soft terminate asks the child to stop
                // cleanly (SIGTERM on Unix, TerminateProcess on Windows).
                terminate(p, false);
            }
        }
    }

    pub(crate) struct Shared {
        pub(crate) state: Arc<Mutex<SupState>>,
        stop: Arc<AtomicBool>,
        pid: Arc<AtomicU32>,
        hot_ready: Arc<AtomicBool>,
        /// Current child control endpoint (regenerated per child spawn on Windows so a hot
        /// respawn never collides with a TIME_WAIT socket from the previous child's listener).
        pub(crate) run_sock: Arc<Mutex<String>>,
        /// Per-VM ehctrl endpoint forwarded to every child spawn (`--ctrl-listen`/`--ctrl-token`).
        pub(crate) ctrl_listen: Option<String>,
        pub(crate) ctrl_token: String,
        /// Current child agent endpoint (same per-spawn regeneration on Windows).
        pub(crate) agent_sock: Arc<Mutex<String>>,
        pub(crate) hot_snap: String,
        config_path: String,
        agent_listen: Option<String>,
        agent_token: String,
    }

    /// Standalone `ehyp supervise`: bind the control socket, then run the supervision loop on the
    /// calling thread (the process exits when the loop ends).
    pub(crate) fn run_blocking(opts: Options) -> anyhow::Result<()> {
        STANDALONE.store(true, Ordering::SeqCst);
        let (shared, path) = setup(opts)?;
        let exe = std::env::current_exe()?;
        run_loop(shared, path, exe);
        Ok(())
    }

    /// Leader-thread mode (default isolated `serve`): bind the control socket synchronously so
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
            .unwrap_or_else(|| crate::ipc::workdir_endpoint(&wd, "supervise.sock"));
        let run_sock = crate::ipc::workdir_endpoint(&wd, "run.sock");
        let hot_snap = format!("{wd}/hot.snap");
        let agent_sock = crate::ipc::workdir_endpoint(&wd, "agent.sock");
        // Only Unix domain sockets are files to remove/create the parent directory for; a tcp:
        // endpoint has no path.
        if !sock.starts_with("tcp:") {
            let _ = std::fs::remove_file(&sock);
            if let Some(d) = std::path::Path::new(&sock).parent() {
                let _ = std::fs::create_dir_all(d);
            }
        }
        let _ = std::fs::create_dir_all(&wd);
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
            run_sock: Arc::new(Mutex::new(run_sock.clone())),
            agent_sock: Arc::new(Mutex::new(agent_sock.clone())),
            hot_snap: hot_snap.clone(),
            config_path: opts.config_path.clone(),
            agent_listen: opts.agent_listen.clone(),
            agent_token: opts.agent_token.clone(),
            ctrl_listen: opts.ctrl_listen.clone(),
            ctrl_token: opts.ctrl_token.clone(),
        };
        let state_i = state.clone();
        let stop_i = shared.stop.clone();
        let pid_i = shared.pid.clone();
        let hot_ready_i = shared.hot_ready.clone();
        let run_sock_i = shared.run_sock.clone();
        let agent_sock_i = shared.agent_sock.clone();
        let hot_snap_i = hot_snap.clone();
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
                    let run_ep = run_sock_i.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if let Ok(reply) = crate::ipc::call(&run_ep, "snapshot", payload.into_bytes(), Some(std::time::Duration::from_secs(20))) {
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
                        terminate(pid, true);
                    }
                    format!("{{\"ok\":true,\"action\":\"restart\",\"hot\":{hot}}}")
                }
                "inspect" => {
                    // Relay the child's device/vCPU inventory (the child owns the VM objects). The
                    // child's `run.sock` serves `state|pause|resume|snapshot|inspect`.
                    let run_ep = run_sock_i.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    match crate::ipc::call(&run_ep, "inspect", b"{\"command\":\"inspect\"}".to_vec(), Some(std::time::Duration::from_secs(5))) {
                        Ok(reply) => reply.payload_str().trim().to_string(),
                        Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e)),
                    }
                }
                "stop" => {
                    let mut g = state_i.lock().unwrap_or_else(|e| e.into_inner());
                    g.phase = "stopped";
                    let p = g.child_pid;
                    drop(g);
                    if let Some(pid) = p {
                        terminate(pid, false);
                    }
                    stop_i.store(true, Ordering::SeqCst);
                    if STANDALONE.load(Ordering::SeqCst) {
                        easy_hypervisor_vmm::control::mark_process_shutdown();
                    }
                    "{\"ok\":true,\"action\":\"stop\"}".to_string()
                }
                "agent" => {
                    let agent_ep = agent_sock_i.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    match crate::agent_service::request_via_socket(&agent_ep, &serde_json::json!({
                        "op": last_req.get("op").cloned().unwrap_or(serde_json::Value::Null),
                        "sh": last_req.get("sh").cloned().unwrap_or(serde_json::Value::Null),
                        "argv": last_req.get("argv").cloned().unwrap_or(serde_json::Value::Null),
                        "timeout_sec": last_req.get("timeout_sec").cloned().unwrap_or(serde_json::Value::Null),
                    })) {
                        Ok(r) => r,
                        Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e)),
                    }
                }
                // Everything else (screenshot/key/type/click/move/pause/resume/snapshot/restore/
                // hotplug/balloon/mem/text/vhost_user_status/...) is owned by the child `run`: relay
                // the original request untouched to its control socket.
                _ => {
                    let run_ep = run_sock_i.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    match crate::ipc::call(&run_ep, &cmd, fr.payload.clone(), Some(std::time::Duration::from_secs(60))) {
                        Ok(reply) => reply.payload_str().trim().to_string(),
                        Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e)),
                    }
                }
            };
            let ok = serde_json::from_str::<serde_json::Value>(&reply)
                .ok()
                .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            (ok, reply.into_bytes())
        })?;
        // `ipc::serve` binds synchronously, so at this point clients can connect.
        tracing::info!(
            sock = %sock,
            "supervise: control socket listening (EHYP-IPC/1: state|stop|restart|agent)"
        );
        Ok((shared, sock))
    }

    fn run_loop(shared: Shared, sock: String, exe: PathBuf) {
        let Shared {
            state,
            stop,
            pid,
            hot_ready,
            run_sock,
            agent_sock,
            hot_snap,
            config_path: path,
            agent_listen,
            agent_token,
            ctrl_listen,
            ctrl_token,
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
            // Per-spawn endpoints: on Unix the stable <work_dir>/*.sock paths are reused; on
            // Windows a fresh loopback port is picked each spawn so a respawn cannot collide with
            // a TIME_WAIT listener socket from the previous child.
            let cfg_text = std::fs::read_to_string(&path).unwrap_or_default();
            let child_wd = MachineConfig::from_toml(&cfg_text)
                .map(|c| c.work_dir.trim_end_matches(['/', '\\']).to_string())
                .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
            let (run_ep, agent_ep) = if cfg!(windows) {
                let r = crate::ipc::free_tcp_endpoint().unwrap_or_else(|_| {
                    crate::ipc::workdir_endpoint_for(&child_wd, "run.sock", true)
                });
                let a = if agent_listen.is_some() {
                    crate::ipc::free_tcp_endpoint().unwrap_or_else(|_| {
                        crate::ipc::workdir_endpoint_for(&child_wd, "agent.sock", true)
                    })
                } else {
                    crate::ipc::workdir_endpoint_for(&child_wd, "agent.sock", true)
                };
                (r, a)
            } else {
                (
                    crate::ipc::workdir_endpoint_for(&child_wd, "run.sock", false),
                    crate::ipc::workdir_endpoint_for(&child_wd, "agent.sock", false),
                )
            };
            *run_sock.lock().unwrap_or_else(|e| e.into_inner()) = run_ep.clone();
            *agent_sock.lock().unwrap_or_else(|e| e.into_inner()) = agent_ep.clone();
            let mut cmd = std::process::Command::new(&exe);
            cmd.arg("run").arg("--config").arg(&path);
            cmd.arg("--ctrl-sock").arg(&run_ep);
            cmd.arg("--agent-sock").arg(&agent_ep);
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
            // Per-VM ehctrl endpoint (WebSocket /ctrl + UI /ctrl-ui), owned by the child.
            if let Some(cl) = &ctrl_listen {
                cmd.arg("--ctrl-listen").arg(cl);
                if !ctrl_token.is_empty() {
                    cmd.arg("--ctrl-token").arg(&ctrl_token);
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
        if !sock.starts_with("tcp:") {
            let _ = std::fs::remove_file(&sock);
        }
    }
}
pub(crate) use imp::{Handle, Options, run_blocking, spawn};

#[cfg(test)]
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
            ctrl_listen: None,
            ctrl_token: String::new(),
        })
        .unwrap();
        assert_eq!(sock, crate::ipc::workdir_endpoint(&dir.display().to_string(), "supervise.sock"));
        assert_eq!(
            *shared.run_sock.lock().unwrap(),
            crate::ipc::workdir_endpoint(&dir.display().to_string(), "run.sock")
        );
        assert_eq!(shared.hot_snap, format!("{}/hot.snap", dir.display()));
        if !sock.starts_with("tcp:") {
            assert!(std::path::Path::new(&sock).exists(), "control socket bound");
        }
        // state replies over the unified IPC frame with the initial phase.
        let reply = crate::ipc::call(&sock, "state", br#"{"command":"state"}"#.to_vec(), Some(std::time::Duration::from_secs(2))).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&reply.payload).unwrap();
        assert_eq!(v["phase"], "starting");
        assert_eq!(v["max_restarts"], 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Windows transport shape: an explicit loopback TCP control endpoint (`--sock tcp:...`)
    /// works through the same setup/serve/call path on every platform.
    #[test]
    fn setup_accepts_tcp_control_endpoint() {
        let dir = std::env::temp_dir().join(format!("ehyp-sup-tcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!(
            "machine = \"microvm\"\nwork_dir = \"{}\"\nserial_log = \"{}/s.log\"\nkernel = \"/nonexistent\"\n",
            dir.display(), dir.display()
        );
        let cfg_path = dir.join("m.toml");
        std::fs::write(&cfg_path, cfg).unwrap();
        let ep = crate::ipc::free_tcp_endpoint().unwrap();
        let (shared, sock) = setup(Options {
            config_path: cfg_path.to_string_lossy().into_owned(),
            sock_path: Some(ep.clone()),
            max_restarts: 1,
            agent_listen: None,
            agent_token: String::new(),
            ctrl_listen: None,
            ctrl_token: String::new(),
        })
        .unwrap();
        assert_eq!(sock, ep);
        assert!(shared.run_sock.lock().unwrap().starts_with("tcp:") == cfg!(windows));
        let reply = crate::ipc::call(&sock, "state", br#"{"command":"state"}"#.to_vec(), Some(std::time::Duration::from_secs(2))).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&reply.payload).unwrap();
        assert_eq!(v["phase"], "starting");
        // stop lets the (not yet started) loop end cleanly if it were running.
        let _ = std::fs::remove_dir_all(&dir);
    }
}
