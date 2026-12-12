//! easy-hypervisor daemon control plane — a drop-in-shaped subset of easyvm's daemon HTTP API.
//!
//! THE SHAPE (modelled on easyvm's `internal/daemon`): one process owns one VM and exposes an HTTP
//! control surface so a supervisor or client drives it with `POST /api/command {json}` instead of
//! re-launching `easy-hypervisor run` each time. This is the piece that lets easy-hypervisor replace `easyvm daemon +
//! qemu` for the operations a walkthrough uses: launch/stop, state, and the interactive surface
//! (screenshot/key/click/type).
//!
//! WHAT IS WIRE-COMPATIBLE (so an easyvm client can talk to it): `POST /api/command` takes a
//! `{command, ...}` JSON body and returns `{ok, error?, state?}`; `GET /api/state` returns the `State`;
//! `GET /api/screen.png` streams a PNG of the framebuffer. Commands implemented here:
//!   ping, state/status, launch, stop/shutdown, screenshot, key, click, double, type, move, balloon
//! Each maps onto what the VMM already exposes (input queue, framebuffer, stop flag, balloon).
//!
//! WHAT IS DELIBERATELY NOT HERE YET: journal/artifact/egress and the walkthrough ("run a .walk file")
//! engine. Those are easyvm-product surfaces, not VMM capabilities; this daemon covers the VM lifecycle
//! and interaction that a client needs to *operate* a booted machine.
//!
//! CONCURRENCY: `MicroVm::run()` blocks the calling thread, so the daemon spawns it on a worker thread
//! and shares three already-`Arc` handles with it: the input queue (key/mouse), the framebuffer
//! (screenshot), and a stop flag (via `easy_hypervisor_vmm::request_stop`). The HTTP thread never blocks.

use std::io::{Read, Write};
use crate::input_map::*;
use crate::png::*;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use easy_hypervisor_config::{MachineConfig, MachineKind};
use easy_hypervisor_vmm::agent_reverse::{AgentListener, AgentSession};
use easy_hypervisor_vmm::guest_agent::AgentClient;
use easy_hypervisor_vmm::virtio_gpu::SharedFb;
use easy_hypervisor_vmm::virtio_input::InputEvent;

/// Shared control handles for one running VM. Cheap to clone into the HTTP threads.
pub struct VmControl {
    pub input: Arc<Mutex<std::collections::VecDeque<InputEvent>>>,
    pub fb: Option<SharedFb>,
    pub agent_addr: Option<String>,
    pub running: Arc<AtomicBool>,
    pub started: std::time::SystemTime,
    pub vnc: Option<String>,
    /// Guest RAM (host_base, len) so the daemon can snapshot it. None if unavailable.
    pub ram: Option<(usize, u64)>,
    /// The reverse agent listener (guest dials out to us). None when `serve` was not given an
    /// `--agent-listen` address; then the `agent` command falls back to the forward HTTP client.
    pub agent: Option<Arc<AgentListener>>,
}

/// The daemon: VM control + its bound HTTP address.
pub struct Daemon {
    /// The startup `--config` VM, if any. The live VM is in `CURRENT` (which `launch`/`stop` mutate);
    /// this keeps the initial handle alive so its run thread / fd owners are not dropped early.
    #[allow(dead_code)]
    pub control: Option<Arc<VmControl>>,
    pub addr: std::net::SocketAddr,
}

/// The CURRENT VM slot: `launch` replaces it, `stop` clears it. The startup `--config` VM is the initial
/// occupant. VM-specific commands (state/screenshot/key/…/stop/snapshot) act on whatever is current.
/// (`easy-hypervisor serve` is one-VM-at-a-time, like easyvm's single slot.)
static CURRENT: Mutex<Option<Arc<VmControl>>> = Mutex::new(None);

/// The daemon-wide reverse agent listener, shared by every VM slot (a `launch` replaces the VM but the
/// agent channel is a property of the daemon, not the guest). Set once by `serve`.
static AGENT_LISTENER: Mutex<Option<Arc<AgentListener>>> = Mutex::new(None);

/// Install the daemon-wide reverse agent listener (`serve --agent-listen`). Later `launch`ed VMs
/// inherit it in `spawn_vm`.
pub fn set_agent_listener(l: Option<Arc<AgentListener>>) {
    *AGENT_LISTENER.lock().unwrap_or_else(|e| e.into_inner()) = l;
}
fn agent_listener() -> Option<Arc<AgentListener>> {
    AGENT_LISTENER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn set_current(c: Arc<VmControl>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
}
fn current() -> Option<Arc<VmControl>> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn clear_current() {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

// ---- fork backend: the VM runs in an isolated CHILD process (serve --fork) --------------------
//
// When `serve --fork` is used, the leader does NOT own an in-process VM. Instead it supervises a
// child `run` process (same logic as `supervise`) and routes VM commands to it over the child's
// unix sockets. This gives the HTTP control plane FAULT ISOLATION: a VM/device crash cannot take
// down the daemon. The in-process path (no --fork) is completely untouched.
pub struct ForkBackend {
    /// The `agent.sock` exposed by the child (data-plane reverse-agent interface).
    pub agent_sock: String,
    /// The `supervise.sock` exposed by the child supervisor (state/restart/stop).
    pub ctrl_sock: String,
    /// The child supervisor pid, so `stop` can signal it.
    pub pid: u32,
}
static FORK: Mutex<Option<Arc<ForkBackend>>> = Mutex::new(None);

// ---- multi-VM registry: one leader manages N isolated VM children (each a supervise process) ------
//
// Enabled by `serve --multi`. Each VM has an id (caller-chosen, e.g. "vm1"); the leader keeps a map
// id -> ForkBackend (child supervisor pid + its sockets under <base>/<id>/). Commands carry a `vm_id`;
//   launch  -> spawn a NEW supervise child for that id (fails if it already exists)
//   state   -> that VM's state; if no vm_id, a summary of all VMs
//   stop    -> stop that VM's child
//   agent   -> relay to that VM's agent.sock
// This is the practical subset of OpenVMM's multi-VM model: one leader, N VM subprocesses, per-VM
// fault isolation — WITHOUT the distributed mesh/leader-election machinery (single host).
static MULTI: Mutex<Option<Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>>> =
    Mutex::new(None);
/// Base dir for per-VM work dirs in multi mode (e.g. /tmp/easy-hypervisor-multi).
static MULTI_BASE: Mutex<Option<String>> = Mutex::new(None);

pub fn enable_multi(base_dir: Option<String>) {
    let map = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    *MULTI.lock().unwrap_or_else(|e| e.into_inner()) = Some(map);
    *MULTI_BASE.lock().unwrap_or_else(|e| e.into_inner()) = base_dir;
}
fn multi_map() -> Option<Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>> {
    MULTI.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn multi_base() -> String {
    MULTI_BASE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| "/tmp/easy-hypervisor-multi".to_string())
}

/// Install the fork backend (`serve --fork`). Once set, dispatch routes VM commands to the child.
pub fn set_fork_backend(b: Option<Arc<ForkBackend>>) {
    *FORK.lock().unwrap_or_else(|e| e.into_inner()) = b;
}
fn fork_backend() -> Option<Arc<ForkBackend>> {
    FORK.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl Daemon {
    /// Start the control HTTP server on `listen`, driving `control`. Returns once the listener is bound;
    /// the accept loop runs on a background thread.
    pub fn serve(listen: &str, control: Option<Arc<VmControl>>) -> std::io::Result<Daemon> {
        let listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        if let Some(c) = &control {
            set_current(c.clone());
        }
        std::thread::spawn(move || {
            // Bound live connection threads so a flood (or clients that connect and stall) can never
            // exhaust the process pid/thread limit. MEASURED LEAK: a client opening connections that
            // hung in a no-timeout `read` grew the daemon to ~9800 threads and hit the pod pids cap.
            static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            use std::sync::atomic::Ordering;
            const MAX_CONN: usize = 64;
            for stream in listener.incoming() {
                match stream {
                    Ok(mut s) => {
                        let n = LIVE.fetch_add(1, Ordering::SeqCst) + 1;
                        if n > MAX_CONN {
                            LIVE.fetch_sub(1, Ordering::SeqCst);
                            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            let _ = s.shutdown(std::net::Shutdown::Both);
                            tracing::warn!(live = MAX_CONN, "daemon control: connection cap reached; rejecting");
                            continue;
                        }
                        std::thread::spawn(move || {
                            if let Err(e) = handle_conn(s) {
                                tracing::debug!(err = %e, "daemon control connection closed");
                            }
                            LIVE.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(e) => tracing::debug!(err = %e, "daemon accept failed"),
                }
            }
        });
        Ok(Daemon { control, addr })
    }
}

/// Build a VM from `config`, start its listeners (VNC/share/metrics) and its run thread, and return
/// the control handles. Used by both `serve` (startup) and `launch` (per request). The run thread ends
/// when the VM stops (request_stop) or the guest halts.
pub fn spawn_vm(config: &MachineConfig) -> anyhow::Result<Arc<VmControl>> {
    let mut vm = match config.machine {
        MachineKind::Pc => {
            if config.kernel.is_some() {
                easy_hypervisor_vmm::MicroVm::create_pc_kernel(config)?
            } else {
                easy_hypervisor_vmm::MicroVm::create_pc(config)?
            }
        }
        MachineKind::Microvm => easy_hypervisor_vmm::MicroVm::create(config)?,
    };
    let input = vm.input_queue();
    let fb = vm.display_fb();
    let (ram_host, ram_len) = vm.ram_region();
    let vnc = config.display.as_ref().map(|d| d.vnc.clone());
    let running = Arc::new(AtomicBool::new(true));
    let ctl = Arc::new(VmControl {
        input: input.clone(),
        fb: fb.clone(),
        agent_addr: None,
        running: running.clone(),
        started: std::time::SystemTime::now(),
        vnc: vnc.clone(),
        ram: if ram_host != 0 {
            Some((ram_host, ram_len))
        } else {
            None
        },
        agent: agent_listener(),
    });
    if let Some(disp) = &config.display {
        if let Some(fb) = &fb {
            let _ = easy_hypervisor_vmm::vnc::spawn_with_input(&disp.vnc, fb.clone(), input.clone());
        }
    }
    if let Some(sh) = &config.share {
        let _ = easy_hypervisor_vmm::share::spawn(&sh.listen, std::path::PathBuf::from(&sh.dir));
    }
    if let Some(m) = &config.metrics {
        let _ = easy_hypervisor_vmm::share::spawn(&m.listen, std::path::PathBuf::from(&config.work_dir));
    }
    std::thread::spawn(move || {
        if let Err(e) = vm.run() {
            tracing::warn!(err = %e, "VM run ended with error");
        }
        running.store(false, Ordering::SeqCst);
        tracing::info!("VM run thread finished");
    });
    Ok(ctl)
}

fn handle_conn(mut s: TcpStream) -> std::io::Result<()> {
    // Bound every connection's blocking IO so a client that connects then stalls (or never completes a
    // request) can NEVER pin a thread forever — that was the thread-leak root cause (no read timeout =>
    // threads piled up to the pids limit). 30s is far longer than any daemon client needs per request.
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let r = handle_conn_inner(&mut s);
    // Explicitly close both directions so the peer's fd is released promptly, not on thread drop.
    let _ = s.shutdown(std::net::Shutdown::Both);
    r
}

fn handle_conn_inner(s: &mut TcpStream) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > 1 << 20 {
            return respond(s, 431, "text/plain", b"head too large");
        }
    }
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    let head_str = String::from_utf8_lossy(&head[..split]).to_string();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");

    // Body (Content-Length only; the daemon API uses small JSON bodies).
    let clen = head_str
        .to_ascii_lowercase()
        .split("content-length:")
        .nth(1)
        .and_then(|rest| rest.split("\r\n").next())
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = head[split + 4..].to_vec();
    while body.len() < clen {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    let body: &[u8] = &body[..body.len().min(clen)];

    // Routes.
    match (method, path) {
        ("GET", "/healthz") => respond(s, 200, "text/plain", b"ok\n"),
        ("GET", "/api/state") | ("GET", "/api/status") => {
            // Fork mode: report the child's state; else the in-process VM slot.
            let st = if let Some(fb) = fork_backend() {
                dispatch_fork(&fb, "state", &serde_json::json!({"command":"state"}))
            } else {
                match current() {
                    Some(c) => state_json(&c),
                    None => state_absent(),
                }
            };
            respond(s, 200, "application/json", st.as_bytes())
        }
        ("GET", "/api/screen.png") | ("GET", "/screen.png") => {
            match current().as_ref().and_then(screenshot_png) {
                Some(png) => respond(s, 200, "image/png", &png),
                None => respond(s, 404, "text/plain", b"no framebuffer\n"),
            }
        }
        ("GET", "/api/text") | ("GET", "/text") => {
            // Decode the legacy VGA text buffer (0xB8000, 80x25, char+attr pairs) straight out of
            // guest physical RAM, so a text-mode guest console (e.g. Solaris's VGA console) can be
            // read without a full VGA device: the guest writes there as ordinary RAM.
            let txt = match current() {
                Some(c) => vga_text(&c),
                None => String::new(),
            };
            respond(s, 200, "text/plain", txt.as_bytes())
        }
        ("POST", "/api/command") | ("POST", "/api/state") => {
            let req = match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(v) => v,
                Err(e) => {
                    return respond(
                        s,
                        400,
                        "application/json",
                        format!("{{\"ok\":false,\"error\":\"bad json: {e}\"}}").as_bytes(),
                    )
                }
            };
            let resp = dispatch(current(), &req);
            respond(s, 200, "application/json", resp.as_bytes())
        }
        _ => respond(s, 404, "text/plain", b"not found\n"),
    }
}

/// Dispatch one `{command, ...}` request and return a JSON response body `{ok, ...}`.
/// Build a `MachineConfig` from an easyvm-style `launch` request. Accepts `kernel`, `disk`, `cmdline`,
/// `memory_mib`, `vcpus`, `work_dir`, `acpi`, and easyvm's verbatim `args` (a qemu argv) — we parse the
/// `-kernel/-initrd/-append/-m/-smp/-machine microvm,…` subset and any `-drive file=…` as the disk.
/// Shape 1 (`config` TOML) is handled by the caller before reaching here.
fn translate_launch(req: &serde_json::Value) -> Result<MachineConfig, String> {
    let s = |k: &str| req.get(k).and_then(|v| v.as_str()).map(|s| s.to_string());
    let u32v = |k: &str| req.get(k).and_then(|v| v.as_u64()).map(|n| n as u32);
    let mut kernel = s("kernel");
    let mut initrd = s("initrd");
    let mut cmdline = s("cmdline");
    let mut disk = s("disk");
    let mut mem = u32v("memory_mib");
    let mut vcpus = u32v("vcpus");
    // Whether the guest wants the acpi=off layout. easyvm passes the machine flags inside `-machine
    // microvm,accel=kvm,acpi=off,pic=on,...`; the BSD/microvm walkthroughs use acpi=off (their
    // kernels' own hints say `hint.acpi.0.disabled="1"`). We MUST honour that here — ignoring it
    // makes an acpi=off guest run with acpi=true, which for FreeBSD means the virtio-blk root disk is
    // only discoverable via ACPI/LNRO0005 and ACPI-mode SMP bring-up, and for NetBSD means the wrong
    // IRQ topology (both observed as boot failures on the CI). Default: acpi on.
    let mut acpi_off = matches!(req.get("acpi").and_then(|v| v.as_bool()), Some(false));
    // Parse easyvm's qemu argv subset if present.
    if let Some(args) = req.get("args").and_then(|v| v.as_array()) {
        let args: Vec<&str> = args.iter().filter_map(|a| a.as_str()).collect();
        let mut i = 0;
        while i < args.len() {
            let a = args[i];
            let next = args.get(i + 1).copied();
            match a {
                "-machine" => {
                    // microvm,accel=kvm,acpi=off,pic=on,... — pull acpi=off/on out of the option list.
                    if let Some(m) = next {
                        for opt in m.split(',') {
                            if opt == "acpi=off" || opt == "acpi=false" {
                                acpi_off = true;
                            } else if opt == "acpi=on" || opt == "acpi=true" {
                                acpi_off = false;
                            }
                        }
                    }
                    i += 1;
                }
                "-kernel" => {
                    kernel = next.map(|s| s.to_string());
                    i += 1;
                }
                "-initrd" | "-initrd-file" => {
                    initrd = next.map(|s| s.to_string());
                    i += 1;
                }
                "-append" => {
                    cmdline = next.map(|s| s.to_string());
                    i += 1;
                }
                "-m" => {
                    if let Some(v) = next {
                        mem = v.trim_end_matches('M').trim_end_matches('m').parse().ok();
                    }
                    i += 1;
                }
                "-smp" => {
                    if let Some(v) = next {
                        vcpus = v.split(',').next().and_then(|n| n.parse().ok()).or(vcpus);
                    }
                    i += 1;
                }
                d if d.starts_with("-drive") || d == "-hda" => {
                    // -drive file=PATH,...  or -hda PATH
                    let spec = next.unwrap_or("").to_string();
                    if let Some(f) = spec.split(',').find_map(|kv| kv.strip_prefix("file=")) {
                        disk = Some(f.to_string());
                    } else if d == "-hda" && !spec.is_empty() {
                        disk = Some(spec);
                    }
                    if next.is_some() {
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let kernel = kernel.ok_or("launch needs a kernel (or a -kernel in args, or a config)")?;
    let mut toml = String::new();
    toml.push_str("machine = \"microvm\"\n");
    // qemu's `microvm` machine defaults to split-irqchip (default_kernel_irqchip_split=true), and that
    // is the only irqchip mode that boots a FreeBSD -smp 2 guest here (the in-kernel irqchip path
    // stalls at smp_init / the AP bring-up). easy-hypervisor's config default is `kernel`, so a daemon that
    // relied on the default ran the wrong irqchip; emit `split` explicitly to match qemu/CH.
    toml.push_str("irqchip = \"split\"\n");
    toml.push_str(&format!("kernel = {}\n", json_str(&kernel)));
    if let Some(i) = &initrd {
        toml.push_str(&format!("initrd = {}\n", json_str(i)));
    }
    if let Some(c) = &cmdline {
        toml.push_str(&format!("cmdline = {}\n", json_str(c)));
    }
    toml.push_str(&format!("memory_mib = {}\n", mem.unwrap_or(1024)));
    let vcpus = vcpus.unwrap_or(1);
    toml.push_str(&format!("vcpus = {vcpus}\n"));
    // `smp` is inferred from vcpus>1 in MachineConfig::from_toml, so it need not be emitted here.
    let work_dir = s("work_dir").unwrap_or_else(|| "/tmp/easy-hypervisor-daemon".into());
    toml.push_str(&format!("work_dir = {}\n", json_str(&work_dir)));
    // Expose the serial console at <work_dir>/console.log (like easyvm) unless the caller overrides it.
    let serial = s("serial_log").unwrap_or_else(|| format!("{work_dir}/console.log"));
    toml.push_str(&format!("serial_log = {}\n", json_str(&serial)));
    if acpi_off {
        toml.push_str("acpi = false\nmptable = true\n");
    }
    if let Some(d) = &disk {
        toml.push_str(&format!(
            "[[disks]]\npath = {}\noverlay = true\n",
            json_str(d)
        ));
    }
    if let Some(vnc) = s("vnc") {
        toml.push_str(&format!("[display]\nvnc = {}\n", json_str(&vnc)));
    }
    MachineConfig::from_toml(&toml).map_err(|e| format!("launch config: {e}"))
}

/// Handle `{"command":"launch", ...}`: build a `MachineConfig`, tear down any current VM, start the new
/// one in the slot, and return the JSON response. Does not require a pre-existing VM.
/// Fork-mode dispatch: relay VM commands to the isolated child process over its unix sockets.
/// The daemon stays alive regardless of child health (fault isolation). Returns the SAME JSON shapes
/// the in-process path returns, so clients (and the 7-OS sweep) can't tell the difference.
/// Multi-VM dispatch: one leader, N isolated VM children keyed by `vm_id`.
fn dispatch_multi(cmd: &str, req: &serde_json::Value) -> String {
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
                    let running = std::path::Path::new(&fb.ctrl_sock).exists();
                    format!("{{\"vm_id\":\"{}\",\"pid\":{},\"running\":{}}}", id, fb.pid, running)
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
            unsafe { libc::kill(fb.pid as libc::pid_t, libc::SIGTERM); }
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
        other => err_json(&format!(
            "command '{}' is not available in --multi mode; it needs the in-process VM. \
             --multi supports: ping, launch, list, state, stop, restart, agent",
            other
        )),
    }
}

fn relay_state(fb: &ForkBackend, vm_id: &str) -> String {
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

fn relay_agent(fb: &ForkBackend, req: &serde_json::Value) -> String {
    let body = req.get("agent_body").and_then(|b| b.as_str())
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
    let relay = serde_json::json!({
        "op": fork_agent_op(req),
        "sh": body.as_ref().and_then(|v| v.get("sh").cloned()).unwrap_or(serde_json::Value::Null),
        "argv": body.as_ref().and_then(|v| v.get("argv").cloned()).unwrap_or(serde_json::Value::Null),
        "timeout_sec": req.get("timeout_sec").cloned().unwrap_or(serde_json::Value::Null),
    });
    match crate::agent_service::request_via_socket(&fb.agent_sock, &relay) {
        Ok(r) => r,
        Err(e) => err_json(&format!("agent.sock: {e}")),
    }
}

/// Spawn a NEW isolated VM child for `vm_id` (multi mode). Per-VM work dir keeps sockets separate.
fn multi_launch(map: &Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>, vm_id: &str, req: &serde_json::Value) -> String {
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
    let toml = match cfg.to_toml() {
        Ok(t) => t,
        Err(e) => return err_json(&format!("serialize config: {e}")),
    };
    let cfg_path = format!("{base}/machine.toml");
    if let Err(e) = std::fs::write(&cfg_path, &toml) {
        return err_json(&format!("write config: {e}"));
    }
    let exe = match std::env::current_exe() { Ok(e) => e, Err(e) => return err_json(&format!("current_exe: {e}")) };
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("supervise").arg("--config").arg(&cfg_path)
        .arg("--sock").arg(format!("{base}/supervise.sock"));
    // Agent listen: allocate a per-VM port? For simplicity the caller may pass agent_listen; else skip.
    if let Some(al) = req.get("agent_listen").and_then(|v| v.as_str()) {
        let al = al.replace("{vm_id}", vm_id);
        cmd.arg("--agent-listen").arg(al);
    }
    match cmd.spawn() {
        Ok(child) => {
            let fb = std::sync::Arc::new(ForkBackend {
                agent_sock: format!("{base}/agent.sock"),
                ctrl_sock: format!("{base}/supervise.sock"),
                pid: child.id(),
            });
            map.lock().unwrap_or_else(|e| e.into_inner()).insert(vm_id.to_string(), fb);
            format!("{{\"ok\":true,\"launched\":true,\"vm_id\":\"{vm_id}\"}}")
        }
        Err(e) => err_json(&format!("spawn vm {vm_id}: {e}")),
    }
}

fn dispatch_fork(fb: &ForkBackend, cmd: &str, req: &serde_json::Value) -> String {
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
            unsafe {
                libc::kill(fb.pid as libc::pid_t, libc::SIGTERM);
            }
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
        "launch" => err_json(
            "launch/replace is not supported in --fork mode; restart the daemon with the desired config",
        ),
        other => err_json(&format!(
            "command '{}' is not available in --fork mode; it needs the in-process VM (screenshot/input/pause/snapshot). \
             --fork supports: ping, state, stop, restart, agent",
            other
        )),
    }
}

/// Map the daemon `agent_path` (/exec,/healthz,/info,/shutdown) to the data-plane `op` field.
fn fork_agent_op(req: &serde_json::Value) -> &'static str {
    let p = req.get("agent_path").and_then(|v| v.as_str()).unwrap_or("/exec");
    match p.trim_start_matches('/') {
        "healthz" | "health" => "healthz",
        "info" => "info",
        "shutdown" => "shutdown",
        _ => "exec",
    }
}

fn launch_vm(req: &serde_json::Value) -> String {
    let ok = |extra: &str| format!("{{\"ok\":true{extra}}}");
    let err = |m: &str| format!("{{\"ok\":false,\"error\":{}}}", json_str(m));
    // Build the config from either an inline TOML `config`, or easyvm-style fields / verbatim qemu `args`.
    let config = match req.get("config").and_then(|v| v.as_str()) {
        Some(toml_text) => match MachineConfig::from_toml(toml_text) {
            Ok(c) => c,
            Err(e) => return err(&format!("bad config: {e}")),
        },
        None => match translate_launch(req) {
            Ok(c) => c,
            Err(e) => return err(&e),
        },
    };
    // Replace the current VM: stop the old one, wait for its run thread to leave KVM_RUN and drop, then
    // build the new one. `request_vm_stop` stops only that guest, not the daemon.
    if current().is_some() {
        easy_hypervisor_vmm::request_vm_stop();
        for _ in 0..50 {
            if current().is_none_or(|c| !c.running.load(Ordering::SeqCst)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        clear_current();
    }
    easy_hypervisor_vmm::install_signal_handlers();
    match spawn_vm(&config) {
        Ok(ctl) => {
            set_current(ctl);
            ok(",\"launched\":true")
        }
        Err(e) => err(&format!("launch: {e:#}")),
    }
}

fn dispatch(ctl_opt: Option<Arc<VmControl>>, req: &serde_json::Value) -> String {
    let cmd = req.get("command").and_then(|c| c.as_str()).unwrap_or("");
    // MULTI-VM MODE: one leader, N isolated VM children keyed by `vm_id`. Checked first.
    if multi_map().is_some() {
        return dispatch_multi(cmd, req);
    }
    // FORK MODE: the VM runs in an isolated child. Route everything to the child's unix sockets so the
    // daemon (this process) stays alive even if the VM crashes. This is checked FIRST and short-circuits
    // the in-process path entirely (which is only used without --fork).
    if let Some(fb) = fork_backend() {
        return dispatch_fork(&fb, cmd, req);
    }
    let ok = |extra: &str| format!("{{\"ok\":true{extra}}}");
    let err = |m: &str| format!("{{\"ok\":false,\"error\":{}}}", json_str(m));
    // `launch` builds/replaces the VM slot, so it does NOT need a current VM. Handle it before the
    // "needs a VM" guard below.
    if cmd == "launch" {
        return launch_vm(req);
    }
    // The `agent` channel is a property of the DAEMON, not the guest: the listener is bound by
    // `serve --agent-listen` and the guest dials out to it. So `agent` works even when no VM slot is
    // populated (not_started) — dispatch it here before the "needs a VM" guard.
    if cmd == "agent" || cmd == "qga" {
        return agent_cmd_standalone(req);
    }
    // Commands that need a live VM. `ping`, `state`, `launch` work without one; everything else reports
    // "not started" if no VM is present, which is the state right after `serve` with no --config / launch.
    let needs_vm = matches!(
        cmd,
        "stop"
            | "shutdown"
            | "destroy"
            | "screenshot"
            | "key"
            | "type"
            | "click"
            | "double"
            | "move"
            | "pause"
            | "resume"
            | "snapshot"
            | "restore"
            | "hotplug"
            | "add_disk"
            | "hotunplug"
            | "remove_disk"
    );
    if needs_vm && ctl_opt.is_none() {
        return err("no VM running (not started); POST launch first");
    }
    let ctl_owned: Arc<VmControl> = match ctl_opt {
        Some(c) => c,
        None => match cmd {
            // ping and state still answer without a VM.
            "ping" => return format!("{{\"ok\":true,\"pong\":true,\"state\":{}}}", state_absent()),
            "state" | "status" => return format!("{{\"ok\":true,\"state\":{}}}", state_absent()),
            _ => return err("no VM running"),
        },
    };
    let ctl = &ctl_owned;
    match cmd {
        "ping" => format!(
            "{{\"ok\":true,\"pong\":true,\"state\":{}}}",
            state_json(ctl)
        ),
        "state" | "status" => format!("{{\"ok\":true,\"state\":{}}}", state_json(ctl)),
        "stop" | "shutdown" | "destroy" => {
            easy_hypervisor_vmm::request_vm_stop();
            ctl.running.store(false, Ordering::SeqCst);
            // Return the daemon to the "not_started" state so the next `state` reflects no VM and a
            // subsequent `launch` starts fresh (easyvm's stop teardown frees the slot).
            clear_current();
            ok("")
        }
        "screenshot" => match screenshot_png(ctl) {
            Some(png) => {
                // easyvm returns {screen:{path,width,height,png(base64)}}. We inline base64 PNG.
                let (w, h) = fb_dims(ctl);
                format!("{{\"ok\":true,\"screen\":{{\"path\":\"\",\"width\":{},\"height\":{},\"png\":\"{}\"}}}}",
                    w, h, base64(&png))
            }
            None => err("no framebuffer"),
        },
        "key" => {
            let k = req.get("key").and_then(|v| v.as_str()).unwrap_or("");
            match key_to_keysym(k) {
                Some(codes) => {
                    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
                    for (sym, down) in codes {
                        q.push_back(InputEvent::key(sym, down));
                    }
                    q.push_back(InputEvent::syn());
                    ok("")
                }
                None => err("unknown key"),
            }
        }
        "type" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let gap = req.get("gap_ms").and_then(|v| v.as_u64()).unwrap_or(0) as u64;
            type_text(ctl, text, gap);
            ok("")
        }
        "click" | "double" => {
            let (x, y) = match (
                req.get("x").and_then(|v| v.as_i64()),
                req.get("y").and_then(|v| v.as_i64()),
            ) {
                (Some(x), Some(y)) => (x, y),
                _ => return err("click needs x and y"),
            };
            let times = if cmd == "double" { 2 } else { 1 };
            click(ctl, x, y, times);
            ok("")
        }
        "move" => {
            let (x, y) = match (
                req.get("x").and_then(|v| v.as_i64()),
                req.get("y").and_then(|v| v.as_i64()),
            ) {
                (Some(x), Some(y)) => (x, y),
                _ => return err("move needs x and y"),
            };
            move_to(ctl, x, y);
            ok("")
        }
        "hotplug" | "add_disk" => {
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if path.is_empty() {
                return err("hotplug needs path");
            }
            easy_hypervisor_vmm::request_hotplug(path);
            // Guest-side rescan: Linux's virtio-mmio is not a hotplug bus, so the pre-declared slot-6
            // ACPI node (LNRO0005) starts with no driver and must be (re)bound after the device appears.
            // virtio-mmio binds devices in ACPI order, so the unbound node is the one without a driver —
            // we bind whichever LNRO node has no driver. This needs the guest agent reachable; if a
            // `guest` IP is given (or the daemon has one), do it and report the resulting device.
            let guest = req
                .get("guest")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| ctl.agent_addr.clone());
            if let Some(g) = guest {
                std::thread::sleep(std::time::Duration::from_millis(150)); // let the mmio device settle
                let host = g.rsplit_once(':').map(|(h, _)| h).unwrap_or(&g).to_string();
                if let Ok(c) = AgentClient::new(&host, 47590) {
                    let sh = "for d in /sys/bus/platform/devices/LNRO*; do \
                              if [ ! -e $d/driver ]; then echo $(basename $d) > /sys/bus/platform/drivers/virtio-mmio/bind; fi; \
                              done; sleep 1; grep vdb /proc/partitions || true";
                    match c.exec_sh(sh, 30) {
                        Ok(r) => {
                            return ok(&format!(
                                ",\"hotplug\":{},\"guest_rescan\":{}",
                                json_str(path),
                                json_str(r.stdout.trim())
                            ))
                        }
                        Err(e) => {
                            return ok(&format!(
                                ",\"hotplug\":{},\"rescan_error\":{}",
                                json_str(path),
                                json_str(&e.to_string())
                            ))
                        }
                    }
                }
            }
            ok(&format!(",\"hotplug\":{}", json_str(path)))
        }
        "hotunplug" | "remove_disk" => {
            easy_hypervisor_vmm::request_hotplug("");
            ok(",\"hotunplug\":true")
        }
        "pause" => {
            easy_hypervisor_vmm::pause_vm();
            ok("")
        }
        "resume" => {
            easy_hypervisor_vmm::resume_vm();
            ok("")
        }
        "restore" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easy-hypervisor.snap");
            let Some((host, len)) = ctl.ram.clone() else {
                return err("no RAM region to restore");
            };
            easy_hypervisor_vmm::pause_vm();
            easy_hypervisor_vmm::snapshot::request_load(path, (host, len));
            let mut waited = 0;
            loop {
                if let Some(r) = easy_hypervisor_vmm::snapshot::take_result() {
                    easy_hypervisor_vmm::resume_vm();
                    return match r {
                        Ok(()) => ok(",\"restored\":true"),
                        Err(e) => err(&format!("restore: {e}")),
                    };
                }
                if waited >= 10000 {
                    easy_hypervisor_vmm::resume_vm();
                    return err("restore timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                waited += 10;
            }
        }
        "snapshot" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easy-hypervisor.snap");
            let Some((host, len)) = ctl.ram.clone() else {
                return err("no RAM region to snapshot");
            };
            // Pause so the run loop leaves KVM_RUN; it then services request_save on its own thread
            // (which owns the vcpu). Poll for the result, then resume.
            easy_hypervisor_vmm::pause_vm();
            easy_hypervisor_vmm::snapshot::request_save(path, (host, len));
            let mut waited = 0;
            loop {
                if let Some(r) = easy_hypervisor_vmm::snapshot::take_result() {
                    easy_hypervisor_vmm::resume_vm();
                    return match r {
                        Ok(()) => ok(&format!(",\"snapshot\":{}", json_str(path))),
                        Err(e) => err(&format!("snapshot: {e}")),
                    };
                }
                if waited >= 10000 {
                    easy_hypervisor_vmm::resume_vm();
                    return err("snapshot timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                waited += 10;
            }
        }
        "balloon" => {
            // We can't reach into the running MicroVm from here (it's owned by the run thread), so this
            // is a no-op acknowledgement unless a channel is wired. Report not-supported for now.
            err("balloon is controlled by the VMM, not the daemon yet")
        }
        other => err(&format!("unknown command {other:?}")),
    }
}

/// State when the daemon has launched no VM (serve started without --config, or after stop). This is the
/// "not_started" state a client checks before calling `launch`.
fn state_absent() -> String {
    "{\"status\":\"not_started\",\"qemu\":{\"running\":false}}".to_string()
}

fn state_json(ctl: &Arc<VmControl>) -> String {
    let running = ctl.running.load(Ordering::SeqCst);
    let status = if running { "running" } else { "finished" };
    let started = ctl
        .started
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let uptime = now_secs().saturating_sub(started);
    let mut fields = vec![
        format!("\"status\":\"{status}\""),
        format!("\"started\":{started}"),
        format!("\"uptime_sec\":{uptime}"),
        format!("\"qemu\":{{\"running\":{running}}}"),
    ];
    if let Some(vnc) = &ctl.vnc {
        fields.push(format!("\"vnc\":{}", json_str(vnc)));
    }
    if let Some(a) = &ctl.agent_addr {
        fields.push(format!("\"agent\":{}", json_str(a)));
    }
    format!("{{{}}}", fields.join(","))
}

pub(crate) fn fb_dims(ctl: &Arc<VmControl>) -> (u32, u32) {
    match &ctl.fb {
        Some(fb) => {
            let f = fb.lock().unwrap_or_else(|e| e.into_inner());
            (f.width, f.height)
        }
        None => (0, 0),
    }
}

/// Encode the current framebuffer (BGRA) as a PNG. None if no display.
fn screenshot_png(ctl: &Arc<VmControl>) -> Option<Vec<u8>> {
    let fb = ctl.fb.as_ref()?;
    let (px, w, h) = {
        let f = fb.lock().unwrap_or_else(|e| e.into_inner());
        (f.pixels.clone(), f.width, f.height)
    };
    if w == 0 || h == 0 {
        return None;
    }
    Some(encode_png_rgb(&px, w, h))
}

/// Decode the legacy VGA text buffer (guest phys 0xB8000: 80x25 cells, each a char byte then an
/// attribute byte) out of the guest RAM host mapping. A text-mode guest console (Solaris/illumos VGA
/// console) writes plain ASCII here as ordinary RAM, so this reads the screen without a VGA device.
fn vga_text(ctl: &Arc<VmControl>) -> String {
    let (host, len) = match ctl.ram {
        Some(x) => x,
        None => return String::new(),
    };
    const B8000: usize = 0xB_8000;
    if host == 0 || (B8000 as u64) + 80 * 25 * 2 > len {
        return String::new();
    }
    let mut out = String::new();
    // SAFETY: guest RAM is a live host mapping of `len` bytes at `host`; we only read the 80x25 text
    // region and bounds-check it above.
    let base = unsafe { (host as *const u8).add(B8000) };
    for row in 0..25 {
        for col in 0..80 {
            let cell = unsafe { base.add((row * 80 + col) * 2) };
            let ch = unsafe { *cell };
            // Trim trailing blanks per line for readability.
            out.push(if ch == 0 || ch == 0x20 { ' ' } else if (0x20..0x7f).contains(&ch) { ch as char } else { '.' });
        }
        let line = out.trim_end().len();
        out.truncate(line);
        out.push('\n');
    }
    out
}

// ---- input helpers -------------------------------------------------------------------------

/// Map an easyvm-style key token (`ret`, `esc`, `ctrl+alt+t`, `a`) to (keysym, down) pairs. We emit
/// the modifier press, the key press, then the releases in reverse — a well-formed key chord.
fn parse_agent_request(req: &serde_json::Value) -> (String, String, u64) {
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

fn agent_cmd_standalone(req: &serde_json::Value) -> String {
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

fn err_json(m: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_str(m))
}

/// Map the easyvm `/api` agent path onto a protocol-v2 op over the reverse session. Returns
/// `(output, status)` where `status` is the exec exit code (or 200 for non-exec ops), matching how
/// easyvm's `Response{Output, Status}` is read by clients.
fn agent_reverse_dispatch(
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
fn parse_exec_body(body: &str) -> Result<(String, Vec<String>), String> {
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

fn json_str(s: &str) -> String {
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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn base64(data: &[u8]) -> String {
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

fn respond(s: &mut TcpStream, status: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn png_has_signature_and_chunks() {
        let px = vec![0u8; 4 * 4 * 4]; // 4x4 BGRA
        let png = encode_png_rgb(&px, 4, 4);
        assert_eq!(
            &png[0..8],
            &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]
        );
        assert!(png.windows(4).any(|w| w == b"IHDR"));
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }
    #[test]
    fn key_chord_shape() {
        let c = key_to_keysym("ctrl+alt+t").unwrap();
        // ctrl down, alt down, t down, t up, alt up, ctrl up
        assert_eq!(c.len(), 6);
        assert_eq!(c[0], (29, true));
        assert_eq!(c[1], (56, true));
    }
    #[test]
    fn base64_roundtrip_len() {
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
    }

    #[test]
    fn agent_request_easyvm_dropin_fields() {
        // easyvm client: path in `text`, body in `agent_body` (JSON string).
        let r = serde_json::json!({"command":"agent","text":"/exec","agent_body":"{\"cmd\":\"id\"}","timeout_sec":30});
        let (p, b, t) = parse_agent_request(&r);
        assert_eq!(p, "/exec");
        assert_eq!(b, "{\"cmd\":\"id\"}");
        assert_eq!(t, 30);
        // legacy names still work.
        let r = serde_json::json!({"agent_path":"/healthz"});
        let (p, b, t) = parse_agent_request(&r);
        assert_eq!((p.as_str(), b.as_str(), t), ("/healthz", "", 120));
        // `body` as a JSON VALUE is serialized; `text` wins over `agent_path`.
        let r = serde_json::json!({"text":"/exec","agent_path":"/x","body":{"cmd":"ls"}});
        let (p, b, _) = parse_agent_request(&r);
        assert_eq!(p, "/exec");
        assert_eq!(b, "{\"cmd\":\"ls\"}");
    }

    #[test]
    fn translate_launch_honours_machine_acpi_off() {
        // easyvm's BSD walkthrough passes acpi=off inside -machine; translate_launch must honour it,
        // otherwise the guest runs with acpi=true and boot fails (FreeBSD mountroot / NetBSD IRQ).
        let req = serde_json::json!({
            "args": [
                "-machine", "microvm,accel=kvm,acpi=off,pic=on,rtc=on,pcie=off,graphics=off",
                "-smp", "2", "-m", "1024",
                "-kernel", "/k/freebsd-kern.bin",
                "-drive", "file=/k/freebsd.raw,if=none,format=raw,id=target",
                "-append", "console=comconsole vfs.root.mountfrom=ufs:/dev/vtbd0"
            ]
        });
        let cfg = translate_launch(&req).unwrap();
        assert_eq!(cfg.acpi, false, "acpi=off from -machine must disable acpi");
        assert_eq!(cfg.mptable, true, "acpi=off implies mptable");
        assert_eq!(cfg.vcpus, 2);
        assert_eq!(cfg.smp, true, "vcpus>1 must enable SMP AP bring-up");
        assert!(
            matches!(cfg.irqchip, easy_hypervisor_config::Irqchip::Split),
            "microvm defaults to split-irqchip (qemu parity); FreeBSD -smp 2 needs it"
        );

        // acpi=on stays on even if the request has no explicit acpi field.
        let req2 = serde_json::json!({
            "args": ["-machine", "microvm,acpi=on", "-kernel", "/k", "-smp", "1"]
        });
        let cfg2 = translate_launch(&req2).unwrap();
        assert_eq!(cfg2.acpi, true);
    }
}
