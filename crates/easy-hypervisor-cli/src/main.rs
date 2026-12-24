//! easy-hypervisor daemon entry point.
//!
//! M1: `easy-hypervisor run --config FILE` loads easy-hypervisor's own machine config (TOML), validates it, builds a
//! microvm on KVM, and runs the vCPU until the guest halts — capturing serial to `console.log`. This
//! is the first milestone that BOOTS a guest. The built-in VNC/display and the input protocol land in
//! later milestones; the pc/UEFI machine is its own path.

use std::process::ExitCode;

use easy_hypervisor_config::MachineConfig;

mod daemon;
mod png;
mod input_map;
mod agent_service;
mod ctrl;
mod ipc;
mod sandbox;
mod seccomp;
mod supervisor;

/// Windows: if the process dies with an access violation, print the faulting address and the
/// module-relative code address to stderr (and to `EHYP_CRASH_LOG` if set), so a hosted-runner smoke
/// log shows where the crash happened without a debugger.
#[cfg(windows)]
fn install_crash_diagnostics() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_POINTERS,
    };
    unsafe extern "system" fn handler(info: *mut EXCEPTION_POINTERS) -> i32 {
        let ep = unsafe { &*info };
        let mut msg = String::new();
        if !ep.ExceptionRecord.is_null() {
            let er = unsafe { &*ep.ExceptionRecord };
            let code = er.ExceptionCode;
            let addr = er.ExceptionAddress as usize;
            let mut target = 0usize;
            let mut rw: u32 = 255;
            if er.NumberParameters >= 2 {
                rw = er.ExceptionInformation[0] as u32;
                target = er.ExceptionInformation[1];
            }
            msg.push_str(&format!(
                "WHPX-CRASH code=0x{code:08x} access={} target=0x{target:x} at=0x{addr:x}",
                match rw { 0 => "read", 1 => "write", 8 => "execute", _ => "?" }
            ));
            if !ep.ContextRecord.is_null() {
                let cx = unsafe { &*ep.ContextRecord };
                msg.push_str(&format!(
                    " rip=0x{:x} rsp=0x{:x} rax=0x{:x} rcx=0x{:x} rdx=0x{:x} rbx=0x{:x} rsi=0x{:x} rdi=0x{:x}",
                    cx.Rip, cx.Rsp, cx.Rax, cx.Rcx, cx.Rdx, cx.Rbx, cx.Rsi, cx.Rdi,
                ));
            }
        }
        #[cfg(windows)]
        {
            let lc = easy_hypervisor_vmm::hv_whpx::last_call();
            if !lc.is_empty() {
                msg.push_str(&format!(" last_whpx_call={lc}"));
            }
        }
        eprintln!("{msg}");
        if let Some(p) = std::env::var_os("EHYP_CRASH_LOG") {
            let _ = std::fs::write(p, format!("{msg}\n"));
        }
        0 // EXCEPTION_CONTINUE_SEARCH: default crash behavior after logging
    }
    // SAFETY: handler is a valid vectored exception handler; it only formats and prints.
    unsafe {
        AddVectoredExceptionHandler(1, Some(handler));
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    install_crash_diagnostics();
    // RUST_LOG filter-string parsing (env-filter) needs regex-automata; a size-oriented build can
    // leave it out (`log-env-filter` off) and get the fixed info level instead.
    #[cfg(feature = "log-env-filter")]
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    #[cfg(not(feature = "log-env-filter"))]
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("run") => match run(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easy-hypervisor run: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("serve") => match serve(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easy-hypervisor serve: {e:#}");
                ExitCode::FAILURE
            }
        },
        // P5 device-process isolation: virtio-blk io_uring backend child process, spawned by
        // `machine_run` when `[sandbox] device_process = true`. The init datagram + fds arrive on
        // fd 3 (socketpair); this process only serves virtqueue requests.
        #[cfg(unix)]
        Some("blk-backend") => match easy_hypervisor_vmm::virtio_blk_worker::run_backend_process() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easy-hypervisor blk-backend: {e}");
                ExitCode::FAILURE
            }
        },
        // P5 device-process isolation: virtio-net host-side backend child process.
        #[cfg(unix)]
        Some("net-backend") => match easy_hypervisor_vmm::net_backend::run_backend_process() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easy-hypervisor net-backend: {e}");
                ExitCode::FAILURE
            }
        },
        Some("supervise") => match supervise(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easy-hypervisor supervise: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("agent") => match agent(args.collect()) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("easy-hypervisor agent: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("easy-hypervisor: unknown command {other:?}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

/// `easy-hypervisor serve --config machine.toml --listen 127.0.0.1:8080` — run the VM and expose an HTTP
/// control plane (a drop-in-shaped subset of easyvm's daemon API: POST /api/command, GET /api/state,
/// /api/screen.png). The VM runs on a worker thread; the HTTP thread drives it via shared handles.
fn serve(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut listen = "127.0.0.1:8080".to_string();
    let mut agent_listen: Option<String> = None;
    let mut agent_token = String::new();
    let mut fork = false;
    let mut multi = false;
    let mut seccomp = false;
    let mut control_sock: Option<String> = None;
    let mut ctrl_listen: Option<String> = None;
    let mut ctrl_token = String::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config_path = it.next(),
            "--listen" => {
                listen = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--listen needs a value"))?
            }
            "--seccomp" => seccomp = true,
            // ehctrl cloud-desktop WebSocket listener (GET /ctrl + /ctrl-ui) for this VM's devices.
            "--ctrl-listen" => {
                ctrl_listen = Some(it.next().ok_or_else(|| anyhow::anyhow!("--ctrl-listen needs a value"))?)
            }
            "--ctrl-token" => {
                ctrl_token = it.next().ok_or_else(|| anyhow::anyhow!("--ctrl-token needs a value"))?
            }
            // Fault isolation: run the VM in a separate child process (leader + child), so a VM/device
            // crash cannot take down the HTTP control plane. The VM commands route to the child.
            "--fork" => fork = true,
            // Multi-VM: one leader manages N isolated VM children, keyed by vm_id in the control API.
            "--multi" => multi = true,
            // Unified EHYP-IPC/1 local control endpoint for the leader (fork/multi modes). Default:
            // `<work_dir>/control.sock` in --fork mode, `<multi_base>/control.sock` in --multi.
            "--control-sock" => control_sock = it.next(),
            // Reverse agent listener: bind this (usually the bridge IP, e.g. 172.30.0.1:47590) so the
            // guest's `easyvm-agent -connect` can dial OUT to us. Optional; without it the `agent`
            // command falls back to the forward HTTP client.
            "--agent-listen" => {
                agent_listen = Some(
                    it.next()
                        .ok_or_else(|| anyhow::anyhow!("--agent-listen needs a value"))?,
                )
            }
            "--agent-token" => {
                agent_token = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--agent-token needs a value"))?
            }
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    // Seccomp: propagate to child VMs via the env var (children read EASY_HYPERVISOR_SECCOMP in
    // seccomp::requested()). In-process serve has no child; it does not filter itself (the leader is
    // long-lived and needs broad syscalls), the filter belongs to the VM/data-plane process.
    if seccomp {
        std::env::set_var("EASY_HYPERVISOR_SECCOMP", "1");
    }
    // Bind the reverse agent listener (if requested) BEFORE the VM starts: the guest's agent dials out
    // the moment it boots, so a listener that appeared later would miss the first connect.
    // In --fork mode the CHILD owns this listener (data plane), so the leader does NOT bind it.
    #[cfg(feature = "agent-protocol")]
    let agent_listener = if fork {
        None
    } else {
        match &agent_listen {
            Some(addr) => {
                let l = easy_hypervisor_vmm::agent_reverse::AgentListener::bind(addr, agent_token.clone())
                    .map_err(|e| anyhow::anyhow!("--agent-listen {addr}: {e}"))?;
                tracing::info!(addr = ?l.local_addr(), "agent reverse listener bound (guest dials out here)");
                Some(std::sync::Arc::new(l))
            }
            None => None,
        }
    };
    // No reverse-agent protocol in this build (`agent-protocol` off): the listener is absent and the
    // `agent` command reports that instead of opening a socket.
    #[cfg(not(feature = "agent-protocol"))]
    let agent_listener: Option<std::sync::Arc<()>> = if agent_listen.is_some() {
        tracing::warn!("--agent-listen ignored: this build lacks the `agent-protocol` feature");
        None
    } else {
        None
    };
    // --config is OPTIONAL: without it the daemon starts with NO VM ("not_started") and a client issues
    // POST /api/command {"command":"launch", ...} to start one. With it, that VM is the initial occupant.
    let config = match &config_path {
        Some(path) => {
            let text = std::fs::read_to_string(path)?;
            let c = MachineConfig::from_toml(&text)?;
            tracing::info!(machine = ?c.machine, "serve: loaded initial config");
            Some(c)
        }
        None => {
            tracing::info!(
                "serve: no --config; starting with no VM (state=not_started; use POST launch)"
            );
            None
        }
    };
    // Expose the guest session over the SAME data-plane unix-socket interface the child (`run`) uses
    // under `supervise`, so clients see one uniform `agent.sock` regardless of in-process vs child VM.
    // (In --fork mode the CHILD serves agent.sock; the leader must NOT bind it.)
    #[cfg(feature = "agent-protocol")]
    if !fork {
        if let (Some(l), Some(c)) = (&agent_listener, &config) {
            let sock = crate::ipc::workdir_endpoint(c.work_dir.trim_end_matches('/'), "agent.sock");
            if let Err(e) = crate::agent_service::AgentService::serve_socket(l.clone(), sock) {
                tracing::warn!(err = %e, "serve: agent.sock exposure failed (in-process agent still works)");
            }
        }
    }
    easy_hypervisor_vmm::control::install_signal_handlers(&std::sync::Arc::new(easy_hypervisor_vmm::VmContext::new()));
    if let Some(config) = &config {
        // Every MachineKind has a constructor (q35/i440fx -> create_pc*, microvm/firecracker ->
        // MicroVm::create); nothing to reject here today.
        let _ = &config.machine;
    }
    // Opt-in worker sandbox (`[sandbox] strict = true`) for in-process `serve`: apply before the VM
    // worker thread is spawned so every VM thread inherits the Landlock/seccomp boundary. (In
    // `--fork`/`--multi` mode the child `run`/`supervise` process applies it itself.)
    if let Some(c) = &config {
        if c.sandbox.strict && !fork && !multi {
            if let Err(e) = crate::sandbox::apply(c) {
                anyhow::bail!("{e}");
            }
        }
    }
    if let Some(c) = &config {
        if !easy_hypervisor_vmm::hypervisor_available(c) {
            anyhow::bail!("hypervisor {:?} is not available on this host", c.hypervisor);
        }
    }
    // The startup machine (initial slot), if --config was given; otherwise the daemon starts EMPTY
    // ("not_started") and a client issues `launch`. `spawn_vm` builds + runs a VM and returns its
    // control handles (shared with the daemon).
    let control: Option<std::sync::Arc<daemon::VmControl>> = if multi {
        // MULTI-VM MODE: the leader manages N isolated VM children; each `launch {vm_id}` spawns one.
        // No initial VM is created here (start with `serve --multi` then POST launch per vm_id).
        daemon::enable_multi(None);
        tracing::info!("serve --multi: multi-VM leader ready (POST launch with vm_id to add VMs)");
        None
    } else if fork {
        // FORK MODE: run the VM in an isolated child process (leader + child) for fault isolation.
        // The child is a `supervise` invocation which itself spawns `run` and exposes both sockets:
        //   <work_dir>/supervise.sock  (state/restart/stop)   <work_dir>/agent.sock (agent data plane)
        // The leader only relays. This is delegated to retain auto-restart-on-crash too.
        if let Some(c) = &config {
            let wd = c.work_dir.trim_end_matches('/').to_string();
            let cfg_path = config_path.clone().ok_or_else(|| anyhow::anyhow!("--fork needs --config"))?;
            // Leader-thread supervision: the leader forks `run` directly (leader -> run, no
            // intermediate `supervise` process), while still exposing supervise.sock and handling
            // restart-on-crash / hot restart.
            let handle = supervisor::spawn(supervisor::Options {
                config_path: cfg_path.clone(),
                sock_path: Some(crate::ipc::workdir_endpoint(&wd, "supervise.sock")),
                max_restarts: 5,
                agent_listen: agent_listen.clone(),
                agent_token: agent_token.clone(),
            })
            .map_err(|e| anyhow::anyhow!("serve --fork: start supervisor: {e}"))?;
            tracing::info!("serve --fork: VM runs in isolated child forked by leader (fault isolation)");
            daemon::set_fork_backend(Some(std::sync::Arc::new(daemon::ForkBackend {
                agent_sock: crate::ipc::workdir_endpoint(&wd, "agent.sock"),
                ctrl_sock: crate::ipc::workdir_endpoint(&wd, "supervise.sock"),
                handle,
            })));
        } else {
            tracing::warn!("serve --fork: no --config; nothing to launch (fork mode needs an initial VM)");
        }
        None
    } else {
        match &config {
            Some(c) => {
                if !easy_hypervisor_vmm::hypervisor_available(c) {
                    anyhow::bail!("hypervisor {:?} is not available on this host", c.hypervisor);
                }
                // A failed initial VM must NOT take the whole daemon down: the control plane should keep
                // serving (so an operator can see the error / issue a corrected `launch`). Log and start
                // with no VM slot instead of `?`-propagating (which exited the process).
                match daemon::spawn_vm(c) {
                    Ok(mut ctl) => {
                        // Share the reverse listener with the VM's control so `agent` can use it.
                        #[cfg(feature = "agent-protocol")]
                        if let Some(l) = &agent_listener {
                            std::sync::Arc::get_mut(&mut ctl).map(|v| v.agent = Some(l.clone()));
                        }
                        #[cfg(not(feature = "agent-protocol"))]
                        let _ = &agent_listener;
                        Some(ctl)
                    }
                    Err(e) => {
                        tracing::error!(err = %e, "serve: initial VM failed to start; control plane stays up (state=not_started)");
                        None
                    }
                }
            }
            None => None,
        }
    };
    // The daemon-wide listener, so a VM started later by `launch` also gets the agent channel.
    daemon::set_agent_listener(agent_listener.clone());
    // Periodic metrics snapshot for a log-scraping supervisor.
    if let Some(secs) = config
        .as_ref()
        .and_then(|c| c.metrics_interval_secs)
        .filter(|s| *s > 0)
    {
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            tracing::info!(status = %easy_hypervisor_vmm::metrics::global().render_status().trim_end(), "metrics");
        });
    }

    // Unified EHYP-IPC/1 local control socket for the leader process: in --fork/--multi the leader
    // itself has no in-process VM, so this is where local IPC clients talk to the control plane
    // (same JSON payloads as POST /api/command, multiplexed frames with request ids + cancel).
    // Propagate an explicit --ctrl-listen/--ctrl-token to VM child processes in --fork mode (the
    // child's `run` reads these env vars, falling back to `[display] ctrl`).
    if fork && !multi {
        if let Some(a) = ctrl_listen.as_deref() {
            std::env::set_var("EHYP_CTRL_LISTEN", a);
        }
        if !ctrl_token.is_empty() {
            std::env::set_var("EHYP_CTRL_TOKEN", &ctrl_token);
        }
    }
    if fork || multi {
        let endpoint = control_sock.clone().unwrap_or_else(|| {
            if multi {
                crate::ipc::workdir_endpoint(daemon::multi_base().trim_end_matches('/'), "control.sock")
            } else {
                let wd = config
                    .as_ref()
                    .map(|c| c.work_dir.trim_end_matches('/').to_string())
                    .unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
                crate::ipc::workdir_endpoint(&wd, "control.sock")
            }
        });
        match daemon::serve_local_control(&endpoint, control.clone()) {
            Ok(()) => tracing::info!(sock = %endpoint, "serve: leader local control socket listening (EHYP-IPC/1)"),
            Err(e) => tracing::warn!(err = %e, sock = %endpoint, "serve: leader local control socket bind failed"),
        }
    }
    let d = daemon::Daemon::serve(&listen, control.clone())?;
    tracing::info!(addr = %d.addr, "easy-hypervisor serve: control API listening (POST /api/command, GET /api/state, /api/screen.png)");
    // ehctrl cloud-desktop control protocol: WebSocket at /ctrl (+ minimal UI at /ctrl-ui), served
    // on the dedicated --ctrl-listen address (in-process VM only; --fork/--multi have no local VM).
    let ctrl_ep = ctrl::resolve_endpoint(
        ctrl_listen.as_deref(),
        &ctrl_token,
        config.as_ref().and_then(|c| c.display.as_ref()),
    );
    if let Some((ctrl_addr, token)) = ctrl_ep.as_ref() {
        match &control {
            Some(ctl) => {
                let backend = std::sync::Arc::new(ctrl::VmBackend::from_control(
                    ctl,
                    config
                        .as_ref()
                        .map(|c| format!("{:?}", c.machine).to_lowercase())
                        .unwrap_or_else(|| "easy-hypervisor".to_string()),
                ));
                match ctrl::start_listener(ctrl_addr, backend, token, "easy-hypervisor") {
                    Ok(a) => tracing::info!(addr = %a, "ehctrl control listener (ws /ctrl, UI /ctrl-ui)"),
                    Err(e) => tracing::warn!(err = %e, addr = %ctrl_addr, "ehctrl listener bind failed"),
                }
            }
            None => {
                // In --fork/--multi mode each VM's ehctrl listener is started by its supervisor
                // thread (per-VM backend), so there is nothing to do in the leader here.
                if !fork && !multi {
                    tracing::warn!(addr = %ctrl_addr, "ehctrl requested but no in-process VM");
                }
            }
        }
    }
    tracing::info!("ready");
    // Serve until SIGTERM/SIGINT. A running VM is stopped cleanly by the signal handler (SHUTDOWN);
    // `launch`/`stop` replace the slot independently while the daemon keeps serving.
    while !easy_hypervisor_vmm::control::process_shutdown() {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    tracing::info!("stopped");
    Ok(())
}

/// `easy-hypervisor agent` — drive the in-guest easyvm-agent over HTTP (the guest must be reachable on the
/// bridge, which our real TAP provides). Subcommands: exec, get, put, health.
///
///   easy-hypervisor agent --host 172.30.1.2 exec -- uname -a
///   easy-hypervisor agent --host 172.30.1.2 exec --sh "curl -fsS http://172.30.1.1:8080/shared/x"
///   easy-hypervisor agent --host 172.30.1.2 get /etc/os-release
///   easy-hypervisor agent --host 172.30.1.2 put /tmp/x ./local-file
///   easy-hypervisor agent --host 172.30.1.2 ls /var/log
///   easy-hypervisor agent --host 172.30.1.2 rm /tmp/x
///   easy-hypervisor agent --host 172.30.1.2 shutdown
///   easy-hypervisor agent --host 172.30.1.2 health --wait 60
fn agent(args: Vec<String>) -> anyhow::Result<i32> {
    use easy_hypervisor_vmm::guest_agent::AgentClient;
    use std::time::Duration;
    let mut host = String::new();
    let mut port: u16 = 0;
    let mut token = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => {
                host = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--host needs a value"))?
            }
            "--port" => {
                port = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--port needs a value"))?
                    .parse()?
            }
            "--token" => {
                token = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--token needs a value"))?
            }
            other => {
                rest.push(other.to_string());
                rest.extend(it);
                break;
            }
        }
    }
    if host.is_empty() {
        anyhow::bail!("--host <guest-ip> is required");
    }
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("");
    let mut client = AgentClient::new(&host, port)?;
    if !token.is_empty() {
        client = client.with_token(token);
    }
    match sub {
        "health" => {
            let wait = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(30u64);
            client
                .wait_ready(Duration::from_secs(wait))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            match client.health() {
                Ok(h) => println!(
                    "agent at {host} reachable: root={} version={}",
                    h.root, h.version
                ),
                Err(_) => println!("agent at {host} reachable"),
            }
            Ok(0)
        }
        "exec" => {
            // after "exec": either "--sh <line>" or "--" argv...
            let mut i = 1;
            let (code, out, err) = if rest.get(i).map(|s| s.as_str()) == Some("--sh") {
                let sh = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--sh needs a line"))?;
                let r = client
                    .exec_sh(sh, 3600)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                (r.code, r.stdout, r.stderr)
            } else {
                if rest.get(i).map(|s| s.as_str()) == Some("--") {
                    i += 1;
                }
                let argv: Vec<&str> = rest[i..].iter().map(|s| s.as_str()).collect();
                if argv.is_empty() {
                    anyhow::bail!("exec needs a command (or --sh <line>)");
                }
                let r = client
                    .exec_argv(&argv, 3600)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                (r.code, r.stdout, r.stderr)
            };
            print!("{out}");
            if !err.is_empty() {
                eprint!("{err}");
            }
            Ok(code)
        }
        "get" => {
            let path = rest
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("get needs a guest path"))?;
            let data = client.read_file(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            use std::io::Write;
            std::io::stdout().write_all(&data)?;
            Ok(0)
        }
        "put" => {
            let gpath = rest
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("put needs <guest-path> <local-file>"))?;
            let lpath = rest
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("put needs <guest-path> <local-file>"))?;
            let data = std::fs::read(lpath)?;
            client
                .write_file(gpath, &data)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("wrote {} bytes to {gpath}", data.len());
            Ok(0)
        }
        "ls" => {
            let path = rest.get(1).map(|s| s.as_str()).unwrap_or("/");
            let entries = client.list_dir(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            for e in entries {
                let kind = if e.is_dir {
                    "d"
                } else if e.symlink {
                    "l"
                } else {
                    "-"
                };
                println!("{kind} {:>12}  {}", e.size, e.name);
            }
            Ok(0)
        }
        "rm" => {
            let path = rest
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("rm needs a guest path"))?;
            client
                .delete_file(path)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(0)
        }
        "shutdown" => {
            client.shutdown().map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("agent at {host}: shutdown requested");
            Ok(0)
        }
        other => {
            anyhow::bail!("unknown agent subcommand {other:?} (exec|get|put|ls|rm|shutdown|health)")
        }
    }
}

fn print_usage() {
    println!(
        "easy-hypervisor — a KVM microvm/pc daemon\n\nUSAGE:\n  easy-hypervisor run --config machine.toml [--no-boot]\n  easy-hypervisor supervise --config machine.toml   # leader + isolated VM child (fault isolation)\n  easy-hypervisor serve --config machine.toml --listen 127.0.0.1:8080   # HTTP control plane\n  easy-hypervisor serve --config machine.toml --ctrl-listen 127.0.0.1:18080  # ehctrl WebSocket UI (/ctrl-ui)\n  easy-hypervisor run --config machine.toml [--ctrl-listen ADDR] [--ctrl-token TOKEN]\n  easy-hypervisor agent --host <guest-ip> exec|get|put|ls|rm|shutdown|health ...\n"
    );
}

/// `easy-hypervisor supervise --config machine.toml [--sock PATH] [--max-restarts N]` — process
/// isolation for the long-running / multi-tenant shape (mesh/OpenVMM-style leader + VM child).
///
/// The leader stays resident and runs the VM as a SEPARATE CHILD PROCESS (`easy-hypervisor run`). If
/// the child crashes / panics / is killed, the LEADER SURVIVES, logs it, and (unlike a plain skeleton)
/// AUTO-RESTARTS the child with a short backoff — a device-model or guest fault cannot take down the
/// control plane, and the VM is re-launched automatically. A unix socket (`--sock`, default
/// `<work_dir>/supervise.sock`) exposes a tiny JSON control API: `state`, `stop`, `restart`.
///
/// The VM hot path is untouched: the child runs the exact same `run` loop (zero per-exit cost). This
/// is the process boundary a later `chipset_device_worker`-style shared-memory DeviceProxy can build
/// on. No new crate dependencies (std + serde_json only).
fn supervise(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut sock_path: Option<String> = None;
    let mut max_restarts: u32 = 5;
    let mut agent_listen: Option<String> = None;
    let mut agent_token = String::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => {
                config_path =
                    Some(it.next().ok_or_else(|| anyhow::anyhow!("--config needs a value"))?)
            }
            "--sock" => sock_path = Some(it.next().ok_or_else(|| anyhow::anyhow!("--sock needs a value"))?),
            // Passed straight to the VM child: the child (data plane) owns the agent channel.
            "--agent-listen" => {
                agent_listen = Some(it.next().ok_or_else(|| anyhow::anyhow!("--agent-listen needs a value"))?)
            }
            "--agent-token" => {
                agent_token = it.next().ok_or_else(|| anyhow::anyhow!("--agent-token needs a value"))?
            }
            "--max-restarts" => {
                max_restarts = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--max-restarts needs a value"))?
                    .parse()
                    .map_err(|e| anyhow::anyhow!("--max-restarts: {e}"))?
            }
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let path = config_path.ok_or_else(|| anyhow::anyhow!("supervise: --config is required"))?;
    supervisor::run_blocking(supervisor::Options {
        config_path: path,
        sock_path,
        max_restarts,
        agent_listen,
        agent_token,
    })
}

fn run(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut no_boot = false;
    let mut agent_listen: Option<String> = None;
    let mut agent_token = String::new();
    let mut seccomp = false;
    let mut ctrl_sock: Option<String> = None;
    let mut agent_sock_override: Option<String> = None;
    let mut restore_path: Option<String> = None;
    let mut migration_listen: Option<String> = None;
    let mut ctrl_listen: Option<String> = None;
    let mut ctrl_token = String::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config_path = it.next(),
            "--no-boot" => no_boot = true,
            "--seccomp" => seccomp = true,
            // Child control socket (EHYP-IPC/1): state / snapshot / pause / resume, used by `supervise`
            // for hot restart (save -> respawn -> restore).
            "--ctrl-sock" => ctrl_sock = it.next(),
            // Leader-selected agent data-plane endpoint (supervise passes a fresh one per child
            // spawn on Windows; defaults to the per-work_dir endpoint).
            "--agent-sock" => agent_sock_override = it.next(),
            // Restore the VM from a snapshot file at startup (run loop services the load while paused).
            "--restore" => restore_path = it.next(),
            // Live migration destination: listen for the source's page stream + meta snapshot.
            "--migration-listen" => {
                migration_listen = Some(it.next().ok_or_else(|| anyhow::anyhow!("--migration-listen needs a value"))?)
            }
            // ehctrl cloud-desktop listener overrides (also settable via `[display] ctrl`).
            "--ctrl-listen" => {
                ctrl_listen = Some(it.next().ok_or_else(|| anyhow::anyhow!("--ctrl-listen needs a value"))?)
            }
            "--ctrl-token" => {
                ctrl_token = it.next().ok_or_else(|| anyhow::anyhow!("--ctrl-token needs a value"))?
            }
            // DATA-PLANE agent channel: the VM child (this process) owns the guest-facing TCP
            // listener and the live session, and serves the leader over <work_dir>/agent.sock.
            "--agent-listen" => {
                agent_listen = Some(it.next().ok_or_else(|| anyhow::anyhow!("--agent-listen needs a value"))?)
            }
            "--agent-token" => {
                agent_token = it.next().ok_or_else(|| anyhow::anyhow!("--agent-token needs a value"))?
            }
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let path = config_path.ok_or_else(|| anyhow::anyhow!("run: --config is required"))?;
    // Install the optional seccomp denylist BEFORE any worker threads are spawned, so every vCPU /
    // device thread inherits it. Opt-in; a filter failure is logged and does not abort the VM.
    if crate::seccomp::requested(seccomp) {
        match crate::seccomp::install_default_filter() {
            Ok(()) => tracing::info!("seccomp: denylist filter installed (before worker threads)"),
            Err(e) => tracing::warn!(err = %e, "seccomp: filter NOT installed (continuing)"),
        }
    }
    let text = std::fs::read_to_string(&path)?;
    let config = MachineConfig::from_toml(&text)?;
    tracing::info!(machine = ?config.machine, memory_mib = config.memory_mib, vcpus = config.vcpus,
        "loaded config");

    // Opt-in worker sandbox (`[sandbox] strict = true`): applied in the single-threaded startup phase
    // before any vCPU/device/worker thread exists. Strict mode fails closed (no silent downgrade).
    if config.sandbox.strict {
        if let Err(e) = crate::sandbox::apply(&config) {
            anyhow::bail!("{e}");
        }
    }

    // Install SIGTERM/SIGINT handling before creating the VM, so a stop request during setup is
    // honoured (the run loop sees SHUTDOWN and returns cleanly) instead of default-terminating.
    easy_hypervisor_vmm::control::install_signal_handlers(&std::sync::Arc::new(easy_hypervisor_vmm::VmContext::new()));

    if !easy_hypervisor_vmm::hypervisor_available(&config) {
        anyhow::bail!("hypervisor {:?} is not available on this host - cannot boot a guest here", config.hypervisor);
    }

    let mut vm = match config.machine {
        easy_hypervisor_config::MachineKind::Q35 | easy_hypervisor_config::MachineKind::I440fx => {
            if config.kernel.is_some() {
                easy_hypervisor_vmm::MicroVm::create_pc_kernel(&config)?
            } else {
                easy_hypervisor_vmm::MicroVm::create_pc(&config)?
            }
        }
        easy_hypervisor_config::MachineKind::Microvm
        | easy_hypervisor_config::MachineKind::Firecracker => {
            easy_hypervisor_vmm::MicroVm::create(&config)?
        }
    };
    tracing::info!(
        "guest created; running until it halts (serial -> {:?})",
        config.serial_log
    );
    if no_boot {
        // Hold the fully-built VMM idle without running the vCPU, so its own memory footprint can be
        // measured with the guest RAM still untouched (lazy mmap). Sleeps forever.
        tracing::info!("--no-boot: VM built, vCPU not started; idling for footprint measurement");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
    // DATA-PLANE agent: this VM child owns the guest-facing reverse-agent TCP listener + live session
    // and serves the leader over <work_dir>/agent.sock (see agent_service). Started before the run
    // loop so the guest's agent can dial out the moment it boots.
    #[cfg(feature = "agent-protocol")]
    let _agent_service = if let Some(addr) = &agent_listen {
        let sock_path = agent_sock_override
            .clone()
            .unwrap_or_else(|| crate::ipc::workdir_endpoint(config.work_dir.trim_end_matches('/'), "agent.sock"));
        match crate::agent_service::AgentService::start(addr, agent_token.clone(), sock_path.clone()) {
            Ok(svc) => {
                tracing::info!(listen = ?svc.listen_addr, sock = %svc.sock_path,
                    "agent channel (data plane): guest dials out here; leader talks over agent.sock");
                Some(svc)
            }
            Err(e) => {
                tracing::warn!(err = %e, "agent channel bind failed; continuing without it");
                None
            }
        }
    } else {
        None
    };
    #[cfg(not(feature = "agent-protocol"))]
    if agent_listen.is_some() {
        tracing::warn!("--agent-listen ignored: this build lacks the `agent-protocol` feature");
    }
    if let Some(vnc_addr) = config.display.as_ref().and_then(|d| d.vnc.as_ref()) {
        match vm.display_fb() {
            Some(fb) => {
                let vctl = vm.control();
                let wake: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(move || vctl.notify_wake());
                match easy_hypervisor_vmm::vnc::spawn_with_input(vnc_addr, fb, vm.input_queue(), Some(wake)) {
                Ok(addr) => {
                    tracing::info!(vnc = %addr, "built-in VNC server listening (with input)")
                }
                Err(e) => tracing::warn!(err = %e, listen = %vnc_addr, "VNC bind failed"),
                }
            }
            None => tracing::warn!("display configured but no framebuffer is available"),
        }
    }
    // ehctrl cloud-desktop channel (preferred over VNC; VNC above stays as compatibility fallback).
    // Endpoint: --ctrl-listen > env (propagated from `serve --fork`) > [display] ctrl.
    let env_ctrl_listen = std::env::var("EHYP_CTRL_LISTEN").ok();
    let env_ctrl_token = std::env::var("EHYP_CTRL_TOKEN").unwrap_or_default();
    let ctrl_ep = ctrl::resolve_endpoint(
        ctrl_listen.as_deref().or(env_ctrl_listen.as_deref()),
        if !ctrl_token.is_empty() { &ctrl_token } else { &env_ctrl_token },
        config.display.as_ref(),
    );
    if let Some((addr, token)) = ctrl_ep {
        let backend = std::sync::Arc::new(ctrl::VmBackend::from_parts(
            vm.display_fb(),
            vm.hid_queue(),
            vm.input_queue(),
            vm.control(),
            vm.devices_handle(),
            vm.snd_tap(),
            format!("{:?}", config.machine).to_lowercase(),
        ));
        match ctrl::start_listener(&addr, backend, &token, "easy-hypervisor") {
            Ok(a) => tracing::info!(addr = %a, "ehctrl control listener (ws /ctrl, UI /ctrl-ui)"),
            Err(e) => tracing::warn!(err = %e, addr = %addr, "ehctrl listener bind failed"),
        }
    }
    if let Some(sh) = &config.share {
        match easy_hypervisor_vmm::share::spawn(&sh.listen, std::path::PathBuf::from(&sh.dir)) {
            Ok(addr) => tracing::info!(share = %addr, dir = %sh.dir,
                "host HTTP share listening (guest: curl http://<host>:<port>/shared/<name>)"),
            Err(e) => tracing::warn!(err = %e, listen = %sh.listen, "share bind failed"),
        }
    }
    // Standalone metrics/status endpoint. Reuses the share server (which serves /metrics, /status,
    // /healthz regardless of the directory), pointed at the work_dir.
    if let Some(m) = &config.metrics {
        match easy_hypervisor_vmm::share::spawn(&m.listen, std::path::PathBuf::from(&config.work_dir)) {
            Ok(addr) => {
                tracing::info!(metrics = %addr, "metrics endpoint listening (/metrics, /status)")
            }
            Err(e) => tracing::warn!(err = %e, listen = %m.listen, "metrics bind failed"),
        }
    }
    // Optional periodic metrics snapshot to the log (for a log-scraping supervisor).
    if let Some(secs) = config.metrics_interval_secs.filter(|s| *s > 0) {
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            tracing::info!(status = %easy_hypervisor_vmm::metrics::global().render_status().trim_end(), "metrics");
        });
    }
    // Restore at startup: the VM's run loop pauses itself, loads the snapshot on the BSP thread and
    // resumes (see MicroVm::run).
    if let Some(rp) = &restore_path {
        easy_hypervisor_vmm::snapshot::set_startup_restore(rp);
    }
    if let Some(ep) = &migration_listen {
        easy_hypervisor_vmm::migration::set_startup_listen(ep);
    }
    // Child control socket (used by `supervise` for hot restart / state).
    if let Some(cs) = &ctrl_sock {
        let cs2 = cs.clone();
        let vctl = vm.control();
        let devices = vm.devices_handle();
        let _ = crate::ipc::serve(cs, move |fr| {
            let parsed = serde_json::from_slice::<serde_json::Value>(&fr.payload).ok();
            let cmd = parsed
                .as_ref()
                .and_then(|v| v.get("command").and_then(|c| c.as_str()))
                .unwrap_or("");
            let reply = match cmd {
                "state" => format!(
                    "{{\"ok\":true,\"paused\":{}}}",
                    vctl.is_paused()
                ),
                "pause" => { vctl.pause_vm(); "{\"ok\":true}".to_string() }
                "resume" => { vctl.resume_vm(); "{\"ok\":true}".to_string() }
                "migrate" => {
                    let ep = parsed
                        .as_ref()
                        .and_then(|v| v.get("endpoint").and_then(|p| p.as_str()))
                        .unwrap_or("")
                        .to_string();
                    if ep.is_empty() {
                        "{\"ok\":false,\"error\":\"migrate needs endpoint\"}".to_string()
                    } else {
                        match easy_hypervisor_vmm::migration::send(&vctl, &ep) {
                            Ok(st) => format!(
                                "{{\"ok\":true,\"rounds\":{},\"precopy_pages\":{},\"final_pages\":{},\"meta_bytes\":{},\"downtime_ms\":{}}}",
                                st.precopy_rounds, st.precopy_pages, st.final_pages, st.meta_bytes, st.downtime_ms
                            ),
                            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e)),
                        }
                    }
                }
                "inspect" => {
                    let paused = vctl.is_paused();
                    let (rip, cr3) = vctl.sampled_pc();
                    let devs = devices.lock().unwrap_or_else(|e| e.into_inner());
                    format!(
                        "{{\"ok\":true,\"paused\":{},\"vcpu\":{{\"rip\":\"{:#x}\",\"cr3\":\"{:#x}\"}},\"devices\":{},\"vhost_user\":{}}}",
                        paused, rip, cr3, devs.devices_json(), devs.vhost_user_status_json()
                    )
                }
                "snapshot" => {
                    let path = parsed
                        .as_ref()
                        .and_then(|v| v.get("path").and_then(|p| p.as_str()))
                        .unwrap_or("/tmp/easy-hypervisor.snap")
                        .to_string();
                    vctl.pause_vm();
                    easy_hypervisor_vmm::snapshot::request_save(&vctl, &path);
                    let mut waited = 0;
                    loop {
                        if let Some(r) = easy_hypervisor_vmm::snapshot::take_result(&vctl) {
                            vctl.resume_vm();
                            break match r {
                                Ok(()) => format!("{{\"ok\":true,\"snapshot\":{}}}", crate::agent_service::json_str_pub(&path)),
                                Err(e) => format!("{{\"ok\":false,\"error\":{}}}", crate::agent_service::json_str_pub(&e.to_string())),
                            };
                        }
                        if waited >= 10000 {
                            vctl.resume_vm();
                            break "{\"ok\":false,\"error\":\"snapshot timed out\"}".to_string();
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        waited += 10;
                    }
                }
                other => format!("{{\"ok\":false,\"error\":\"unknown command {}\"}}", other),
            };
            let ok = serde_json::from_str::<serde_json::Value>(&reply)
                .ok()
                .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            (ok, reply.into_bytes())
        });
        tracing::info!(sock = %cs2, "run: child control socket listening");
    }
    // Readiness: all listeners are bound and the VMM is about to enter the run loop. A supervisor
    // (systemd Type=notify, k8s readiness) can watch for this line; SIGTERM from here on stops cleanly.
    tracing::info!("ready");
    vm.run()?;
    tracing::info!("stopped");
    Ok(())
}
