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
use easy_hypervisor_vmm::framebuffer::SharedFb;
use easy_hypervisor_vmm::input::InputEvent;

mod wire;
use wire::{agent_cmd_standalone, base64, json_str, now_secs, respond};
mod fork;
use fork::dispatch_multi;

/// Shared control handles for one running VM. Cheap to clone into the HTTP threads.
pub(crate) struct VmControl {
    pub input: Arc<Mutex<std::collections::VecDeque<InputEvent>>>,
    pub fb: Option<SharedFb>,
    pub agent_addr: Option<String>,
    pub running: Arc<AtomicBool>,
    pub started: std::time::SystemTime,
    pub vnc: Option<String>,
    /// This VM's control context (stop/pause/snapshot/hotplug/balloon signalling).
    pub ctl: Arc<easy_hypervisor_vmm::control::VmContext>,
    /// Guest RAM mapping (host_base, len) for text-mode reads. None if unavailable.
    pub ram: Option<(usize, u64)>,
    /// This VM's HID queue when it has an xHCI controller.
    pub hid: Option<easy_hypervisor_vmm::input::HidQueue>,
    /// This VM's shared device set (for diagnostics JSON).
    pub devices: Arc<Mutex<easy_hypervisor_vmm::Devices>>,
    /// Shared PCM tap of this VM's virtio-snd playback stream (ehctrl audio).
    pub snd_tap: Option<Arc<Mutex<easy_hypervisor_vmm::virtio_snd::PcmTap>>>,
}

/// The daemon: VM control + its bound HTTP address.
pub(crate) struct Daemon {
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

fn set_current(c: Arc<VmControl>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
}
fn current() -> Option<Arc<VmControl>> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn clear_current() {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

// ---- isolated-VM leader (default `serve` mode) ----------------------------------------------
//
// By default `serve` is a leader that does NOT own an in-process VM: it manages one or N isolated
// `run` children keyed by `vm_id` (supervisor thread + `run` process per VM). A `--config` given at
// startup becomes the initial VM (id `default` unless `--vm-id` is set); without `--config` the
// leader starts empty and VMs are added with `{"command":"launch","vm_id":...}`. The bare
// in-process single-VM daemon is requested with `serve --standalone --config ...`.
//
// Each VM has an id (caller-chosen, e.g. "vm1"); the leader keeps a map id -> ForkBackend (child
// supervisor pid + its sockets under <base>/<id>/). Commands carry an optional `vm_id`:
//   launch  -> spawn a NEW supervised child for that id (fails if it already exists)
//   state   -> that VM's state; if no vm_id (and several VMs), a summary of all VMs
//   stop    -> stop that VM's child
//   agent   -> relay to that VM's agent.sock
// When only one VM exists (or the `default` id exists), commands without `vm_id` target it, so
// single-VM workflows (`serve --config ...` + `agent`/`stop`) work unchanged.
pub(crate) struct ForkBackend {
    /// The `supervise.sock` exposed by the supervisor (state/restart/stop).
    pub ctrl_sock: String,
    /// In-leader supervisor handle (current `run` pid, stop flag). The leader runs the supervision
    /// loop itself and forks `run` directly, so there is no separate `supervise` process.
    pub handle: crate::supervisor::Handle,
    /// The ehctrl WebSocket listen address for this VM (explicit, `[display] ctrl`, or a
    /// leader-allocated per-VM loopback port). Reported in `state`/`inspect`/`list`.
    pub ctrl_listen: Option<String>,
    /// True when ehctrl requires a CONTROL token (i.e. a `ctrl_token` is configured).
    pub ctrl_auth: bool,
}

/// Allowed `vm_id` shape: it is used as a path component under the multi base dir, so reject
/// empty, `.`/`..`, path separators and anything outside `[A-Za-z0-9._-]` (max 64 chars).
pub(crate) fn validate_vm_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(format!("invalid vm_id {id:?}: must be 1..=64 chars"));
    }
    if id == "." || id == ".." || id.starts_with('.') {
        return Err(format!("invalid vm_id {id:?}: must not start with '.'"));
    }
    if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
        return Err(format!("invalid vm_id {id:?}: allowed chars are [A-Za-z0-9._-]"));
    }
    Ok(())
}

/// HTTP control-plane token (`--api-token` / `EHYP_API_TOKEN`). Empty = auth disabled (logged).
static API_TOKEN: Mutex<Option<String>> = Mutex::new(None);

pub(crate) fn set_api_token(token: Option<String>) {
    *API_TOKEN.lock().unwrap_or_else(|e| e.into_inner()) = token.filter(|t| !t.is_empty());
}

/// Constant-time comparison for HTTP token checks (length is not secret here: we compare fixed
/// short tokens; still avoid early exit on content).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// Check whether an HTTP request may access the control surface. `/healthz` is always open; all
/// other paths require the configured token (if any) via `Authorization: Bearer <t>`,
/// `X-Ehyp-Token: <t>` or `?token=<t>`. Returns true when allowed.
fn http_authorized(head: &str, target: &str) -> bool {
    if head.starts_with("GET /healthz") || head.starts_with("GET /healthz?") {
        return true;
    }
    let token = match API_TOKEN.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        Some(t) => t,
        None => return true,
    };
    let want = token.as_bytes();
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if name.eq_ignore_ascii_case("authorization") {
            if let Some(rest) = value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("bearer ")) {
                if ct_eq(rest.trim().as_bytes(), want) {
                    return true;
                }
            }
        } else if name.eq_ignore_ascii_case("x-ehyp-token") && ct_eq(value.as_bytes(), want) {
            return true;
        }
    }
    if let Some((_, q)) = target.split_once('?') {
        for kv in q.split('&') {
            if let Some(v) = kv.strip_prefix("token=") {
                if ct_eq(v.as_bytes(), want) {
                    return true;
                }
            }
        }
    }
    false
}
static MULTI: Mutex<Option<Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>>> =
    Mutex::new(None);
/// Base dir for per-VM work dirs (e.g. /tmp/easy-hypervisor-multi).
static MULTI_BASE: Mutex<Option<String>> = Mutex::new(None);
/// Default VM id for a startup `--config` (and for `launch` requests that omit `vm_id`).
pub(crate) const DEFAULT_VM_ID: &str = "default";

pub(crate) fn enable_multi(base_dir: Option<String>) {
    let map = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    *MULTI.lock().unwrap_or_else(|e| e.into_inner()) = Some(map);
    *MULTI_BASE.lock().unwrap_or_else(|e| e.into_inner()) = base_dir;
}
pub(crate) fn multi_map() -> Option<Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>>> {
    MULTI.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
pub(crate) fn multi_base() -> String {
    MULTI_BASE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .or_else(|| std::env::var("EHYP_MULTI_BASE").ok())
        .unwrap_or_else(|| {
            std::env::temp_dir()
                .join("easy-hypervisor-multi")
                .to_string_lossy()
                .into_owned()
        })
}

/// Launch a VM child from a config file for the default isolated `serve` mode (the initial
/// `--config` VM). Returns the assigned vm_id on success. If `agent_listen` is given it is passed
/// to the child as the guest-facing reverse-agent address; otherwise a per-VM unix/TCP ingress
/// socket under the config's work_dir is used and the config's default `[agent] forward` is
/// rewritten to it.
pub(crate) fn launch_from_file(
    vm_id: &str,
    path: &str,
    ctrl_listen: Option<&str>,
    ctrl_token: &str,
) -> Result<(), String> {
    let map = match multi_map() {
        Some(m) => m,
        None => return Err("isolated leader not enabled".into()),
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
    fork::launch_child(
        &map,
        vm_id,
        &text,
        fork::LaunchMode::StartupFile {
            ctrl_listen: ctrl_listen.map(|s| s.to_string()),
            ctrl_token: ctrl_token.to_string(),
        },
    )
}

impl Daemon {
    /// Start the control HTTP server on `listen`, driving `control`. Returns once the listener is bound;
    /// the accept loop runs on a background thread.
    pub(crate) fn serve(listen: &str, control: Option<Arc<VmControl>>) -> std::io::Result<Daemon> {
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
pub(crate) fn spawn_vm(config: &MachineConfig) -> anyhow::Result<Arc<VmControl>> {
    if !easy_hypervisor_vmm::hypervisor_available(config) {
        anyhow::bail!("hypervisor {:?} is not available on this host", config.hypervisor);
    }
    let mut vm = match config.machine {
        MachineKind::Q35 | MachineKind::I440fx => {
            if config.kernel.is_some() {
                easy_hypervisor_vmm::MicroVm::create_pc_kernel(config)?
            } else {
                easy_hypervisor_vmm::MicroVm::create_pc(config)?
            }
        }
        MachineKind::Microvm | MachineKind::Firecracker => {
            easy_hypervisor_vmm::MicroVm::create(config)?
        }
    };
    let input = vm.input_queue();
    let fb = vm.display_fb();
    let (ram_host, ram_len) = vm.ram_region();
    let vm_ctl = vm.control();
    let hid = vm.hid_queue();
    let snd_tap = vm.snd_tap();
    let devices = vm.devices_handle();
    let vnc = config.display.as_ref().and_then(|d| d.vnc.clone());
    let running = Arc::new(AtomicBool::new(true));
    let ctl = Arc::new(VmControl {
        input: input.clone(),
        fb: fb.clone(),
        agent_addr: None,
        running: running.clone(),
        started: std::time::SystemTime::now(),
        vnc: vnc.clone(),
        ctl: vm_ctl.clone(),
        ram: if ram_host != 0 {
            Some((ram_host, ram_len))
        } else {
            None
        },
        hid: hid.clone(),
        snd_tap,
        devices,
    });
    if let Some(vnc_addr) = config.display.as_ref().and_then(|d| d.vnc.as_ref()) {
        if let Some(fb) = &fb {
            let w: Arc<dyn Fn() + Send + Sync> = { let c = vm_ctl.clone(); Arc::new(move || c.notify_wake()) };
            let _ = easy_hypervisor_vmm::vnc::spawn_with_input(vnc_addr, fb.clone(), input.clone(), Some(w));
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
    if !http_authorized(&head_str, target) {
        return respond(
            s,
            401,
            "application/json",
            b"{\"ok\":false,\"error\":\"unauthorized (set Authorization: Bearer <api-token>)\"}",
        );
    }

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
            // Isolated leader mode (default): report the child's state; else the in-process slot
            // used by `--standalone`.
            let st = if multi_map().is_some() {
                dispatch_multi("state", &serde_json::json!({"command":"state"}))
            } else {
                match current() {
                    Some(c) => state_json(&c),
                    None => state_absent(),
                }
            };
            respond(s, 200, "application/json", st.as_bytes())
        }
        ("GET", "/api/screen.png") | ("GET", "/screen.png") => {
            if multi_map().is_some() {
                // Isolated leader: ask the target VM's child for a PNG (base64 in the JSON reply).
                let reply = dispatch_multi("screenshot", &serde_json::json!({"command":"screenshot"}));
                if let Some(png) = reply_png_b64(&reply) {
                    respond(s, 200, "image/png", &png)
                } else {
                    respond(s, 404, "text/plain", b"no framebuffer\n")
                }
            } else {
                match current().as_ref().and_then(screenshot_png) {
                    Some(png) => respond(s, 200, "image/png", &png),
                    None => respond(s, 404, "text/plain", b"no framebuffer\n"),
                }
            }
        }
        ("GET", "/api/text") | ("GET", "/text") => {
            // Decode the legacy VGA text buffer (0xB8000, 80x25, char+attr pairs) straight out of
            // guest physical RAM, so a text-mode guest console (e.g. Solaris's VGA console) can be
            // read without a full VGA device: the guest writes there as ordinary RAM.
            let txt = if multi_map().is_some() {
                let reply = dispatch_multi("text", &serde_json::json!({"command":"text"}));
                serde_json::from_str::<serde_json::Value>(&reply)
                    .ok()
                    .and_then(|v| v.get("text").and_then(|t| t.as_str()).map(|s| s.to_string()))
                    .unwrap_or_default()
            } else {
                match current() {
                    Some(c) => vga_text(&c),
                    None => String::new(),
                }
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

/// Serve the unified EHYP-IPC/1 local control endpoint for the leader process (fault-isolated
/// isolated leader / `--standalone`). Every local control-plane operation goes through the same
/// JSON payloads the HTTP `/api/command` compatibility layer uses (`dispatch`), so both surfaces
/// stay in lockstep; requests are multiplexed on one connection with ids and cancellation handled
/// by `ipc::serve`.
pub(crate) fn serve_local_control(endpoint: &str, control: Option<Arc<VmControl>>) -> std::io::Result<()> {
    crate::ipc::serve(endpoint, move |fr| {
        let req = match serde_json::from_slice::<serde_json::Value>(&fr.payload) {
            Ok(v) => v,
            Err(e) => {
                let reply = format!("{{\"ok\":false,\"error\":\"bad json: {e}\"}}");
                return (false, reply.into_bytes());
            }
        };
        let reply = dispatch(control.clone(), &req);
        let ok = serde_json::from_str::<serde_json::Value>(&reply)
            .ok()
            .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
            .unwrap_or(false);
        (ok, reply.into_bytes())
    })
}

/// Dispatch one `{command, ...}` request and return a JSON response body `{ok, ...}`.
/// Build a `MachineConfig` from an easyvm-style `launch` request. Accepts `kernel`, `disk`, `cmdline`,
/// `memory_mib`, `vcpus`, `work_dir`, `acpi`, and easyvm's verbatim `args` (a qemu argv) — we parse the
/// `-kernel/-initrd/-append/-m/-smp/-machine microvm,…` subset and any `-drive file=…` as the disk.
/// Shape 1 (`config` TOML) is handled by the caller before reaching here.
pub(crate) fn translate_launch(req: &serde_json::Value) -> Result<MachineConfig, String> {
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
    let work_dir = s("work_dir").unwrap_or_else(|| "/tmp/easy-hypervisor-daemon".into());
    toml.push_str(&format!("work_dir = {}\n", json_str(&work_dir)));
    let serial = s("serial_log").unwrap_or_else(|| format!("{work_dir}/console.log"));
    toml.push_str(&format!("serial_log = {}\n", json_str(&serial)));
    if let Some(d) = &disk {
        toml.push_str(&format!("disk = {}\n", json_str(d)));
    }
    if acpi_off {
        toml.push_str("mptable = true\n[acpi]\ntables = false\n");
    }
    if let Some(vnc) = s("vnc") {
        toml.push_str(&format!("[display]\nvnc = {}\n", json_str(&vnc)));
    }
    MachineConfig::from_toml(&toml).map_err(|e| format!("launch config: {e}"))
}

/// Handle `{"command":"launch", ...}`: build a `MachineConfig`, tear down any current VM, start the new
/// one in the slot, and return the JSON response. Does not require a pre-existing VM.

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
    if let Some(cur) = current() {
        cur.ctl.request_vm_stop();
        for _ in 0..50 {
            if current().is_none_or(|c| !c.running.load(Ordering::SeqCst)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        clear_current();
    }
    match spawn_vm(&config) {
        Ok(ctl) => {
            set_current(ctl);
            ok(",\"launched\":true")
        }
        Err(e) => err(&format!("launch: {e:#}")),
    }
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub(crate) fn dispatch(ctl_opt: Option<Arc<VmControl>>, req: &serde_json::Value) -> String {
    let cmd = req.get("command").and_then(|c| c.as_str()).unwrap_or("");
    // ISOLATED LEADER MODE (the default `serve`): one leader, one or N supervised VM children keyed
    // by `vm_id`. Short-circuits the in-process path entirely, which is only used by `--standalone`.
    if multi_map().is_some() {
        return dispatch_multi(cmd, req);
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
            | "evio_volume"
            | "evio_port"
            | "evio_stats"
            | "hotunplug"
            | "remove_disk"
            | "inspect"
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
        "inspect" => {
            // Device + vCPU inventory: device list from the active Devices set, vhost-user backend
            // status, and the last sampled RIP/CR3 (populated under EHYP_RIP_SAMPLE) plus pause state.
            let paused = ctl.ctl.is_paused();
            let (rip, cr3) = ctl.ctl.sampled_pc();
            format!(
                "{{\"ok\":true,\"running\":{},\"paused\":{},\"vcpu\":{{\"rip\":\"{:#x}\",\"cr3\":\"{:#x}\"}},\"devices\":{},\"vhost_user\":{}}}",
                ctl.running.load(Ordering::SeqCst),
                paused,
                rip,
                cr3,
                ctl.devices.lock().unwrap_or_else(|e| e.into_inner()).devices_json(),
                ctl.devices.lock().unwrap_or_else(|e| e.into_inner()).vhost_user_status_json(),
            )
        }
        "stop" | "shutdown" | "destroy" => {
            ctl.ctl.request_vm_stop();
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
        "text" => {
            let txt = vga_text(ctl);
            format!("{{\"ok\":true,\"text\":{}}}", json_str(&txt))
        }
        "key" => {
            let k = req.get("key").and_then(|v| v.as_str()).unwrap_or("");
            // xHCI USB HID keyboard (Windows/macOS): map single chars, named keys and
            // "+"-joined combos (e.g. "ctrl+alt+del") to HID boot-keyboard reports.
            // No-op when the machine has no xHCI device.
            if let Some(q) = &ctl.hid {
                if let Some(events) = hid_key_events(k) {
                    let c = ctl.ctl.clone();
                    for ev in events {
                        easy_hypervisor_vmm::input::inject_hid_event_into(q, &|| c.notify_wake(), ev);
                    }
                    return ok("");
                }
            }
            match key_to_keysym(k) {
                Some(codes) => {
                    {
                        let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
                        for (sym, down) in codes {
                            q.push_back(InputEvent::key(sym, down));
                        }
                        q.push_back(InputEvent::syn());
                    }
                    // A guest sitting in HLT (a boot menu, a text prompt, a desktop login) is parked in
                    // KVM_RUN and only wakes on an eventfd/SIGUSR1 kick. The VNC input thread does this;
                    // the HTTP `key` path must too, or the keystroke sits in the queue forever.
                    ctl.ctl.notify_wake();
                    // Arm the i8042 trace so the next controller polls are recorded. Without this the
                    // trace budget is consumed by boot-time polls and the post-injection window is
                    // never observed (MEASURED: 300 entries all spent during startup).
                    ctl.ctl
                        .ps2_inject_armed
                        .store(true, std::sync::atomic::Ordering::Relaxed);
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
        "evio_volume" => {
            // Phase G: manage evio-blk volumes on the stable PCI controller.
            // {"command":"evio_volume","op":"add","path":"...","read_only":false}
            // {"command":"evio_volume","op":"remove","id":N}
            // {"command":"evio_volume","op":"list"}
            let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("list");
            let mut dev = ctl.devices.lock().unwrap_or_else(|e| e.into_inner());
            match op {
                "add" => {
                    let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("");
                    if path.is_empty() {
                        return err("evio_volume add needs path");
                    }
                    let ro = req.get("read_only").and_then(|v| v.as_bool()).unwrap_or(false);
                    let id = req.get("id").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or_else(|| {
                        dev.evio_volume_ids().into_iter().max().unwrap_or(0).saturating_add(1)
                    });
                    let work = path.rsplit_once('/').map(|(d, _)| d).unwrap_or(".").to_string();
                    let file = match easy_hypervisor_vmm::diskfile::open_disk(path, false, &work) {
                        Ok(f) => f,
                        Err(e) => return err(&format!("evio_volume open {path}: {e}")),
                    };
                    match dev.evio_volume_add(id, file, ro) {
                        Ok(()) => ok(&format!(",\"volume\":{id},\"read_only\":{ro}")),
                        Err(e) => err(&format!("evio_volume add: {e}")),
                    }
                }
                "remove" => {
                    let Some(id) = req.get("id").and_then(|v| v.as_u64()) else {
                        return err("evio_volume remove needs id");
                    };
                    match dev.evio_volume_remove(id as u32) {
                        Ok(()) => ok(&format!(",\"volume\":{id},\"removed\":true")),
                        Err(e) => err(&format!("evio_volume remove: {e}")),
                    }
                }
                _ => {
                    let ids = dev.evio_volume_ids();
                    let list: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
                    ok(&format!(",\"volumes\":[{}]", list.join(",")))
                }
            }
        }
        "evio_stats" => {
            // Phase I: evio-channel statistics.
            // {"command":"evio_stats"}                 -> host counters + last guest STATS_REPLY
            // {"command":"evio_stats","request":true}  -> send STATS_REQ to the guest first
            let mut dev = ctl.devices.lock().unwrap_or_else(|e| e.into_inner());
            if req.get("request").and_then(|v| v.as_bool()).unwrap_or(false) {
                if let Err(e) = dev.evio_request_stats() {
                    return err(&format!("evio_stats request: {e}"));
                }
            }
            let (rx, tx, reqs, reply) = dev.evio_stats();
            let reply_json = match reply {
                Some((g_rx, g_tx, g_req)) => format!(
                    ",\"guest\":{{\"rx_bytes\":{g_rx},\"tx_bytes\":{g_tx},\"requests\":{g_req}}}"
                ),
                None => String::new(),
            };
            ok(&format!(
                ",\"rx_frames\":{rx},\"tx_frames\":{tx},\"requests\":{reqs}{reply_json}"
            ))
        }
        "evio_port" => {
            // Phase H: manage evio-net ports on the stable PCI controller.
            // {"command":"evio_port","op":"add","id":N,"mac":"52:54:00:12:34:56"}
            // {"command":"evio_port","op":"remove","id":N}
            // {"command":"evio_port","op":"list"}
            let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("list");
            let mut dev = ctl.devices.lock().unwrap_or_else(|e| e.into_inner());
            match op {
                "add" => {
                    let id = req.get("id").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or_else(|| {
                        dev.evio_port_ids().into_iter().max().unwrap_or(0).saturating_add(1)
                    });
                    let mac_s = req.get("mac").and_then(|v| v.as_str()).unwrap_or("");
                    let mac = match parse_mac(mac_s) {
                        Some(m) => m,
                        None => return err("evio_port add needs mac like 52:54:00:12:34:56"),
                    };
                    match dev.evio_port_add(id, mac) {
                        Ok(()) => ok(&format!(",\"port\":{id},\"mac\":\"{}\"", mac_s)),
                        Err(e) => err(&format!("evio_port add: {e}")),
                    }
                }
                "remove" => {
                    let Some(id) = req.get("id").and_then(|v| v.as_u64()) else {
                        return err("evio_port remove needs id");
                    };
                    match dev.evio_port_remove(id as u32) {
                        Ok(()) => ok(&format!(",\"port\":{id},\"removed\":true")),
                        Err(e) => err(&format!("evio_port remove: {e}")),
                    }
                }
                _ => {
                    let ids = dev.evio_port_ids();
                    let list: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
                    ok(&format!(",\"ports\":[{}]", list.join(",")))
                }
            }
        }
        "hotplug" | "add_disk" => {
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if path.is_empty() {
                return err("hotplug needs path");
            }
            ctl.ctl.request_hotplug(path);
            // Guest-side rescan over the evio-channel EVRP bridge (replaces the old forward
            // HTTP agent): Linux's virtio-mmio is not a hotplug bus, so bind whichever LNRO node
            // has no driver and report the resulting block device.
            if req.get("guest").and_then(|v| v.as_str()).is_some()
                || ctl.agent_addr.is_some()
                || cfg!(feature = "dev-evio")
            {
                std::thread::sleep(std::time::Duration::from_millis(150)); // let the mmio device settle
                let sh = "for d in /sys/bus/platform/devices/LNRO*; do \
                          if [ ! -e $d/driver ]; then echo $(basename $d) > /sys/bus/platform/drivers/virtio-mmio/bind; fi; \
                          done; sleep 1; grep vdb /proc/partitions || true";
                match wire::evio_agent_dispatch("/exec", &format!("{{\"sh\":{}}}", json_str(sh)), 30) {
                    Ok((out, _)) => {
                        return ok(&format!(
                            ",\"hotplug\":{},\"guest_rescan\":{}",
                            json_str(path),
                            json_str(out.trim())
                        ))
                    }
                    Err(e) => {
                        return ok(&format!(
                            ",\"hotplug\":{},\"rescan_error\":{}",
                            json_str(path),
                            json_str(&e)
                        ))
                    }
                }
            }
            ok(&format!(",\"hotplug\":{}", json_str(path)))
        }
        "hotunplug" | "remove_disk" => {
            ctl.ctl.request_hotplug("");
            ok(",\"hotunplug\":true")
        }
        "pause" => {
            ctl.ctl.pause_vm();
            ok("")
        }
        "resume" => {
            ctl.ctl.resume_vm();
            ok("")
        }
        "restore" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easy-hypervisor.snap");
            ctl.ctl.pause_vm();
            easy_hypervisor_vmm::snapshot::request_load(&ctl.ctl, path);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if let Some(r) = easy_hypervisor_vmm::snapshot::take_result(&ctl.ctl) {
                    ctl.ctl.resume_vm();
                    return match r {
                        Ok(()) => ok(",\"restored\":true"),
                        Err(e) => err(&format!("restore: {e}")),
                    };
                }
                if std::time::Instant::now() >= deadline {
                    ctl.ctl.resume_vm();
                    return err("restore timed out");
                }
                ctl.ctl.wait_paused(std::time::Duration::from_millis(20));
            }
        }
        "snapshot" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easy-hypervisor.snap");
            // Pause so the run loop leaves KVM_RUN; it then services request_save on its own thread
            // (which owns the vcpu). Poll for the result, then resume.
            ctl.ctl.pause_vm();
            easy_hypervisor_vmm::snapshot::request_save(&ctl.ctl, path);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if let Some(r) = easy_hypervisor_vmm::snapshot::take_result(&ctl.ctl) {
                    ctl.ctl.resume_vm();
                    return match r {
                        Ok(()) => ok(&format!(",\"snapshot\":{}", json_str(path))),
                        Err(e) => err(&format!("snapshot: {e}")),
                    };
                }
                if std::time::Instant::now() >= deadline {
                    ctl.ctl.resume_vm();
                    return err("snapshot timed out");
                }
                ctl.ctl.wait_paused(std::time::Duration::from_millis(20));
            }
        }
        "vhost_user_status" => {
            let json = ctl.devices.lock().unwrap_or_else(|e| e.into_inner()).vhost_user_status_json();
            ok(&format!(",\"vhost_user\":{json}"))
        }
        "balloon" => {
            // `{"command":"balloon","pages":N}` sets the target; `{"command":"balloon","hint":true}`
            // asks the guest to report free pages (FREE_PAGE_HINT queue); omit both to query `actual`.
            if req.get("hint").and_then(|v| v.as_bool()).unwrap_or(false) {
                ctl.ctl.request_free_page_hint();
                ok(",\"balloon_hint\":true")
            } else {
                match req.get("pages").and_then(|v| v.as_u64()) {
                    Some(pages) => {
                        ctl.ctl.request_balloon(pages.min(u32::MAX as u64) as u32);
                        ok(&format!(",\"balloon_pages\":{pages}"))
                    }
                    None => {
                        let actual = ctl.ctl.balloon_actual();
                        ok(&format!(",\"balloon_actual\":{actual}"))
                    }
                }
            }
        }
        "mem" => {
            // `{"command":"mem","size_mib":N}` sets virtio-mem requested_size (0 = unplug all);
            // `{"command":"mem","size_bytes":N}` does the same in bytes; omit both to query status.
            let bytes = req
                .get("size_bytes")
                .and_then(|v| v.as_u64())
                .or_else(|| req.get("size_mib").and_then(|v| v.as_u64()).map(|m| m.saturating_mul(1 << 20)));
            match bytes {
                Some(b) => {
                    ctl.ctl.request_mem_size(b);
                    ok(&format!(",\"mem_requested_bytes\":{b}"))
                }
                None => {
                    let st = ctl.ctl.mem_status();
                    match st {
                        Some((region, block, plugged, requested)) => ok(&format!(
                            ",\"mem\":{{\"region_bytes\":{region},\"block_bytes\":{block},\"plugged_bytes\":{plugged},\"requested_bytes\":{requested},\"region_mib\":{},\"block_mib\":{},\"plugged_mib\":{},\"requested_mib\":{}}}",
                            region >> 20, block >> 20, plugged >> 20, requested >> 20
                        )),
                        None => ok(",\"mem\":null"),
                    }
                }
            }
        }
        other => err(&format!("unknown command {other:?}")),
    }
}

/// State when the daemon has launched no VM (serve started without --config, or after stop). This is the
/// "not_started" state a client checks before calling `launch`.
fn state_absent() -> String {
    "{\"status\":\"not_started\",\"qemu\":{\"running\":false}}".to_string()
}

/// `state_absent` for the isolated-leader dispatch module.
pub(crate) fn state_absent_pub() -> String {
    state_absent()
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
    // RAM-backed display framebuffers (BochsVBE / virtio-vga BAR0 VRAM): the guest writes pixels
    // straight into KVM RAM with no device callback, so re-blit them before encoding.
    ctl.devices.lock().unwrap_or_else(|e| e.into_inner()).refresh_display();
    let fb = ctl.fb.as_ref()?;
    let (px, w, h) = {
        let f = fb.lock().unwrap_or_else(|e| e.into_inner());
        (f.pixels.clone(), f.width, f.height)
    };
    if std::env::var_os("EASY_HYPERVISOR_VGA_DUMP").is_some() {
        let nz = px.iter().filter(|&&b| b != 0).count();
        tracing::info!(w, h, nz, "screenshot_png framebuffer");
    }
    if w == 0 || h == 0 {
        return None;
    }
    Some(encode_png_rgb(&px, w, h))
}

/// Decode a `{"ok":true,"screen":{"png":"<base64>"}}` reply into raw PNG bytes.
fn reply_png_b64(reply: &str) -> Option<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_str(reply).ok()?;
    let b64 = v.get("screen")?.get("png")?.as_str()?;
    base64_decode(b64)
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
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = val(bytes[i])? as u32;
        let b = val(bytes[i + 1])? as u32;
        let c = match bytes[i + 2] {
            b'=' => 64,
            x => val(x)? as u32,
        };
        let d = match bytes[i + 3] {
            b'=' => 64,
            x => val(x)? as u32,
        };
        out.push(((a << 2) | (b >> 4)) as u8);
        if c != 64 {
            out.push((((b & 0xf) << 4) | (c >> 2)) as u8);
        }
        if d != 64 {
            out.push((((c & 0x3) << 6) | d) as u8);
        }
        i += 4;
    }
    Some(out)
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
/// Map a key spec (single char, named key like "enter"/"esc"/"del"/"up", or a "+"-joined combo such
/// as "ctrl+alt+del") to xHCI HID boot-keyboard events (down in order, then up in reverse). Returns
/// None when the spec is not representable as HID boot keys (caller falls back to the keysym path).
fn hid_key_events(spec: &str) -> Option<Vec<easy_hypervisor_vmm::input::HidEvent>> {
    use easy_hypervisor_vmm::input::HidEvent;
    // modifier bits: bit0 LCtrl, bit1 LShift, bit2 LAlt, bit3 LGui
    let parse_token = |tok: &str| -> Option<(u8, u8)> {
        let t = tok.trim().to_ascii_lowercase();
        let named: Option<(u8, u8)> = match t.as_str() {
            "ctrl" | "control" | "lctrl" => Some((0xe0, 0x01)),
            "shift" | "lshift" => Some((0xe1, 0x02)),
            "alt" | "lalt" => Some((0xe2, 0x04)),
            "super" | "meta" | "win" | "gui" => Some((0xe3, 0x08)),
            "enter" | "ret" | "return" => Some((0x28, 0)),
            "esc" | "escape" => Some((0x29, 0)),
            "backspace" | "bs" => Some((0x2a, 0)),
            "tab" => Some((0x2b, 0)),
            "space" => Some((0x2c, 0)),
            "del" | "delete" => Some((0x4c, 0)),
            "insert" | "ins" => Some((0x49, 0)),
            "home" => Some((0x4a, 0)),
            "end" => Some((0x4d, 0)),
            "pageup" | "pgup" => Some((0x4b, 0)),
            "pagedown" | "pgdn" => Some((0x4e, 0)),
            "right" => Some((0x4f, 0)),
            "left" => Some((0x50, 0)),
            "down" => Some((0x51, 0)),
            "up" => Some((0x52, 0)),
            "f1" => Some((0x3a, 0)), "f2" => Some((0x3b, 0)), "f3" => Some((0x3c, 0)),
            "f4" => Some((0x3d, 0)), "f5" => Some((0x3e, 0)), "f6" => Some((0x3f, 0)),
            "f7" => Some((0x40, 0)), "f8" => Some((0x41, 0)), "f9" => Some((0x42, 0)),
            "f10" => Some((0x43, 0)), "f11" => Some((0x44, 0)), "f12" => Some((0x45, 0)),
            _ => None,
        };
        if let Some(v) = named {
            return Some(v);
        }
        if t.chars().count() == 1 {
            let c = t.chars().next().unwrap();
            return match c {
                'a'..='z' => Some((0x04 + (c as u8 - b'a'), 0)),
                '1'..='9' => Some((0x1e + (c as u8 - b'1'), 0)),
                '0' => Some((0x27, 0)),
                '-' => Some((0x2d, 0)),
                '=' => Some((0x2e, 0)),
                '[' => Some((0x2f, 0)),
                ']' => Some((0x30, 0)),
                '\\' => Some((0x31, 0)),
                ';' => Some((0x33, 0)),
                '\'' => Some((0x34, 0)),
                '`' => Some((0x35, 0)),
                ',' => Some((0x36, 0)),
                '.' => Some((0x37, 0)),
                '/' => Some((0x38, 0)),
                _ => None,
            };
        }
        None
    };
    // Expand single uppercase ASCII letters ("A", "ctrl+A") into shift + lowercase so the Shift
    // modifier is pressed like a real keyboard. Owned strings keep the token list alive.
    let mut parts: Vec<String> = Vec::new();
    for p in spec.split('+') {
        if p.trim().is_empty() {
            return None;
        }
        let mut cs = p.trim().chars();
        let c0 = cs.next().unwrap();
        if cs.next().is_none() && c0.is_ascii_uppercase() {
            parts.push("shift".to_string());
            parts.push(c0.to_ascii_lowercase().to_string());
        } else {
            parts.push(p.trim().to_string());
        }
    }
    let parsed: Vec<(u8, u8)> = parts.iter().map(|p| parse_token(p)).collect::<Option<_>>()?;
    // combo = all modifiers (mods != 0) plus exactly one non-modifier key code
    let mods: u8 = parsed.iter().filter(|(c, _)| *c >= 0xe0 && *c <= 0xe7).fold(0u8, |a, (_, m)| a | m);
    let keys: Vec<u8> = parsed.iter().filter(|(c, _)| !(*c >= 0xe0 && *c <= 0xe7)).map(|(c, _)| *c).collect();
    if keys.len() > 1 {
        return None;
    }
    if keys.is_empty() && mods == 0 {
        return None;
    }
    let mut evs = Vec::new();
    if mods != 0 {
        evs.push(HidEvent::RawKey { code: 0, mods, down: true });
    }
    for &code in &keys {
        evs.push(HidEvent::RawKey { code, mods: 0, down: true });
    }
    for &code in keys.iter().rev() {
        evs.push(HidEvent::RawKey { code, mods: 0, down: false });
    }
    if mods != 0 {
        // Release must carry the same modifier bits as the press: the xHCI keyboard applies
        // `kb_mod &= !mods` on up, so `mods: 0` left Shift/Ctrl/Alt stuck down after a combo
        // (e.g. shift+f10) and corrupted every later keystroke in the guest.
        evs.push(HidEvent::RawKey { code: 0, mods, down: false });
    }
    Some(evs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::parse_agent_request;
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
    fn base64_decode_roundtrip() {
        for data in [b"".as_slice(), b"abc", b"ab", b"a", b"\x89PNG\r\n\x1a\n0123"] {
            let enc = base64(data);
            assert_eq!(base64_decode(&enc).unwrap(), data);
        }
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
        // `text` is the only path field; the old `agent_path` name is rejected (ignored -> empty).
        let r = serde_json::json!({"agent_path":"/healthz"});
        let (p, b, t) = parse_agent_request(&r);
        assert_eq!((p.as_str(), b.as_str(), t), ("", "", 120));
        // `body` as a JSON VALUE is serialized.
        let r = serde_json::json!({"text":"/exec","body":{"cmd":"ls"}});
        let (p, b, _) = parse_agent_request(&r);
        assert_eq!(p, "/exec");
        assert_eq!(b, "{\"cmd\":\"ls\"}");
    }

    #[test]
    fn parse_exec_body_cwd_env() {
        let (sh, argv, cwd, env) = crate::daemon::wire::parse_exec_body(
            r#"{"sh":"pwd","cwd":"C:\\Temp","env":{"A":"1"}}"#).unwrap();
        assert_eq!(sh, "pwd");
        assert!(argv.is_empty());
        assert_eq!(cwd, "C:\\Temp");
        assert_eq!(env, vec!["A=1".to_string()]);
        let (_, _, cwd, env) = crate::daemon::wire::parse_exec_body(r#"{"argv":["id"]}"#).unwrap();
        assert_eq!(cwd, "");
        assert!(env.is_empty());
        assert!(crate::daemon::wire::parse_exec_body("{}").is_err());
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
        assert!(!cfg.acpi.tables, "acpi=off from -machine must disable acpi");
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
        assert!(cfg2.acpi.tables);
    }

    #[test]
    fn local_control_socket_serves_multi_ops_via_ehyp_ipc() {
        // Enable multi mode and bind the leader local control socket on a loopback port.
        enable_multi(Some(
            std::env::temp_dir().join(format!("ehyp-multi-ipc-{}", std::process::id())).to_string_lossy().into_owned(),
        ));
        let ep = crate::ipc::free_tcp_endpoint().unwrap();
        serve_local_control(&ep, None).unwrap();
        let mut c = crate::ipc::Client::connect(&ep).unwrap();
        // ping / list / missing-vm errors all go through the unified frame protocol.
        let r = c.call("ping", br#"{"command":"ping"}"#.to_vec(), Some(std::time::Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert!(r.payload_str().contains("\"pong\":true"));
        let r = c.call("list", br#"{"command":"list"}"#.to_vec(), Some(std::time::Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert!(r.payload_str().contains("\"vms\":[]"));
        let r = c.call("state", br#"{"command":"state","vm_id":"nope"}"#.to_vec(), Some(std::time::Duration::from_secs(3))).unwrap();
        assert!(!r.ok, "unknown vm_id is an ERR frame");
        assert!(r.payload_str().contains("no such vm_id"));
        // Normalize state so later tests in this process see fork-mode (no leak of the multi flag).
        *multi_map().unwrap().lock().unwrap() = Default::default();
    }

    #[test]
    fn validate_vm_id_rejects_path_traversal_and_bad_chars() {
        for ok in ["vm1", "default", "vm-2_x.y", "A"] {
            assert!(validate_vm_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", ".hidden", "sp ace", &"x".repeat(65)] {
            assert!(validate_vm_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn http_token_gates_api_but_not_healthz() {
        // No token configured -> everything open.
        set_api_token(None);
        assert!(http_authorized("GET /api/state HTTP/1.1\r\nHost: x\r\n", "/api/state"));
        set_api_token(Some("secret".into()));
        assert!(http_authorized("GET /healthz HTTP/1.1\r\nHost: x\r\n", "/healthz"));
        assert!(!http_authorized("GET /api/state HTTP/1.1\r\nHost: x\r\n", "/api/state"));
        assert!(!http_authorized("POST /api/command HTTP/1.1\r\nAuthorization: Bearer wrong\r\n", "/api/command"));
        assert!(http_authorized("POST /api/command HTTP/1.1\r\nAuthorization: Bearer secret\r\n", "/api/command"));
        assert!(http_authorized("POST /api/command HTTP/1.1\r\nX-Ehyp-Token: secret\r\n", "/api/command"));
        assert!(http_authorized("GET /api/text HTTP/1.1\r\nHost: x\r\n", "/api/text?token=secret"));
        assert!(!http_authorized("GET /api/text HTTP/1.1\r\nHost: x\r\n", "/api/text?token=nope"));
        set_api_token(None);
    }

    #[test]
    fn resolve_vm_defaults_and_ambiguity() {
        // Pure registry logic over fake backends (no child is spawned).
        fn fb() -> Arc<ForkBackend> {
            Arc::new(ForkBackend {
                    ctrl_sock: String::new(),
                handle: crate::supervisor::Handle {
                    pid: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                    stop: Arc::new(AtomicBool::new(false)),
                },
                ctrl_listen: None,
                ctrl_auth: false,
            })
        }
        let map: Arc<Mutex<std::collections::HashMap<String, Arc<ForkBackend>>>> =
            Arc::new(Mutex::new(Default::default()));
        let req = |id: &str| serde_json::json!({"vm_id": id});
        // Empty: no vm_id is an error ("not started"); explicit id is "no such vm_id".
        let e = fork::resolve_vm(&map, &req("")).err().unwrap();
        assert!(e.contains("no VM running"), "{e}");
        let e = fork::resolve_vm(&map, &req("nope")).err().unwrap();
        assert!(e.contains("no such vm_id"), "{e}");
        // A single VM is addressed implicitly by commands without vm_id.
        map.lock().unwrap().insert("vm1".into(), fb());
        assert_eq!(fork::resolve_vm(&map, &req("")).unwrap().0, "vm1");
        assert_eq!(fork::resolve_vm(&map, &req("vm1")).unwrap().0, "vm1");
        // The startup `default` VM wins over a second VM when vm_id is omitted.
        map.lock().unwrap().insert("default".into(), fb());
        map.lock().unwrap().insert("vm2".into(), fb());
        assert_eq!(fork::resolve_vm(&map, &req("")).unwrap().0, "default");
        // Without `default`, several VMs make an omitted vm_id ambiguous.
        map.lock().unwrap().remove("default");
        map.lock().unwrap().insert("vm3".into(), fb());
        let e = fork::resolve_vm(&map, &req("")).err().unwrap();
        assert!(e.contains("vm_id is required"), "{e}");
        // Explicit id still works with many VMs.
        assert_eq!(fork::resolve_vm(&map, &req("vm3")).unwrap().0, "vm3");
    }
}
