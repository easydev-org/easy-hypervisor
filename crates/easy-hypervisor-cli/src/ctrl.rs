//! `ehctrl` glue for the daemon: an in-process VM backend (`CtrlBackend` over `VmControl`'s VMM
//! devices), the WebSocket session loop, and a `--ctrl-listen` server.
//!
//! Data sources are the VM's VMM devices only (same layer as VNC):
//!   * video: `VmControl.fb` (`Devices::display_fb()`, refreshed via `Devices::refresh_display()`),
//!   * input: `VmControl.hid` (xHCI HID) and `VmControl.input` (VIRTIO-INPUT event queue),
//!   * wake: `VmControl.ctl.notify_wake()`.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use easy_hypervisor_vmm::ctrl::protocol::*;
use easy_hypervisor_vmm::ctrl::session::{CtrlBackend, CtrlConfig, CtrlLink, CtrlSession};
use easy_hypervisor_vmm::ctrl::ws::{self, WsMessage, WsRequest};
use easy_hypervisor_vmm::framebuffer::SharedFb;
use easy_hypervisor_vmm::input::{HidQueue, InputEvent};

use crate::daemon::VmControl;

/// `CtrlBackend` over an in-process VM's `VmControl`.
pub(crate) struct VmBackend {
    pub fb: Option<SharedFb>,
    pub hid: Option<HidQueue>,
    pub input: Arc<std::sync::Mutex<VecDeque<InputEvent>>>,
    pub ctl: Arc<easy_hypervisor_vmm::control::VmContext>,
    pub devices: Arc<std::sync::Mutex<easy_hypervisor_vmm::Devices>>,
    pub snd_tap: Option<Arc<std::sync::Mutex<easy_hypervisor_vmm::virtio_snd::PcmTap>>>,
    pub name: String,
}

impl VmBackend {
    pub(crate) fn from_control(ctl: &Arc<VmControl>, name: String) -> Self {
        VmBackend {
            fb: ctl.fb.clone(),
            hid: ctl.hid.clone(),
            input: ctl.input.clone(),
            ctl: ctl.ctl.clone(),
            devices: ctl.devices.clone(),
            snd_tap: ctl.snd_tap.clone(),
            name,
        }
    }
}

impl VmBackend {
    /// Build a backend directly from a running `MicroVm` (used by the standalone `run` process,
    /// which does not go through the daemon's `VmControl`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        fb: Option<SharedFb>,
        hid: Option<HidQueue>,
        input: Arc<std::sync::Mutex<VecDeque<InputEvent>>>,
        ctl: Arc<easy_hypervisor_vmm::control::VmContext>,
        devices: Arc<std::sync::Mutex<easy_hypervisor_vmm::Devices>>,
        snd_tap: Option<Arc<std::sync::Mutex<easy_hypervisor_vmm::virtio_snd::PcmTap>>>,
        name: String,
    ) -> Self {
        VmBackend { fb, hid, input, ctl, devices, snd_tap, name }
    }
}

impl CtrlBackend for VmBackend {
    fn framebuffer(&self) -> Option<SharedFb> {
        self.fb.clone()
    }
    fn refresh_display(&self) {
        self.devices.lock().unwrap_or_else(|e| e.into_inner()).refresh_display();
    }
    fn hid_queue(&self) -> Option<HidQueue> {
        self.hid.clone()
    }
    fn input_queue(&self) -> Arc<std::sync::Mutex<VecDeque<InputEvent>>> {
        self.input.clone()
    }
    fn wake(&self) {
        self.ctl.notify_wake();
    }
    fn snd_tap(&self) -> Option<Arc<std::sync::Mutex<easy_hypervisor_vmm::virtio_snd::PcmTap>>> {
        self.snd_tap.clone()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
}

/// Read an HTTP request head up to `\r\n\r\n` (bounded). Returns the head text; any bytes after the
/// terminator are returned as leftover (normally empty: WebSocket clients wait for the 101).
pub(crate) fn read_http_head(s: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof before header end"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 2]).to_string();
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        if buf.len() > 1 << 20 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "head too large"));
        }
    }
}

/// Minimal browser UI for `ehctrl` (raw BGRA frames over WebSocket + input). Served at `GET /ctrl-ui`.
pub(crate) const CTRL_UI_HTML: &str = include_str!("ctrl_ui.html");

struct WsSink {
    out: Arc<std::sync::Mutex<TcpStream>>,
}
impl CtrlLink for WsSink {
    fn send_frame(&mut self, typ: u8, flags: u8, payload: &[u8]) {
        let frame = encode_frame(typ, flags, payload);
        let mut g = self.out.lock().unwrap_or_else(|e| e.into_inner());
        // Chunk at 1 MiB per WS message (receiver reassembles the ehctrl byte stream).
        for chunk in frame.chunks(1 << 20) {
            if ws::write_binary(&mut g, chunk).is_err() {
                return;
            }
        }
    }
}

/// Parse as many complete ehctrl frames as possible from `pending` and feed them to `session`.
/// Returns false if the session asked to close.
fn feed_pending(session: &mut CtrlSession, link: &mut dyn CtrlLink, pending: &mut Vec<u8>) -> bool {
    loop {
        let Some((fr, used)) = decode_frame(pending) else {
            if pending.len() >= 6 && !frame_len_ok(pending) {
                // Oversized/corrupt length: drop the connection.
                return false;
            }
            return true;
        };
        let typ = fr.typ;
        let flags = fr.flags;
        let payload = fr.payload.to_vec();
        pending.drain(..used);
        if !session.on_client_frame(typ, flags, &payload, link) {
            return false;
        }
    }
}

/// Serve one WebSocket `/ctrl` session on `s` (the upgrade request `req` was already parsed and the
/// 101 response is written here). A reader thread blocks on WS messages and hands them to this
/// thread over a channel so the session can pump video frames at the configured fps without
/// timeouts disturbing partial WS reads.
pub(crate) fn serve_ws_session(mut s: TcpStream, req: &WsRequest, backend: Arc<dyn CtrlBackend>, cfg: CtrlConfig) {
    let _ = s.set_nodelay(true);
    if let Err(e) = ws::write_handshake_response(&mut s, req) {
        tracing::debug!(err = %e, "ctrl: handshake write failed");
        return;
    }
    let reader = match s.try_clone() {
        Ok(r) => r,
        Err(_) => return,
    };
    let out = Arc::new(std::sync::Mutex::new(s));
    let mut session = CtrlSession::new(backend, cfg);
    let mut link = WsSink { out: out.clone() };
    session.send_hello(&mut link);

    // Reader thread: WS frames -> channel (one message = its raw payload bytes).
    let (tx, rx) = std::sync::mpsc::channel::<WsMessage>();
    let mut reader = reader;
    std::thread::Builder::new()
        .name("ehyp-ctrl-ws".into())
        .spawn(move || loop {
            match ws::read_message(&mut reader) {
                Some(m) => {
                    let done = matches!(m, WsMessage::Close);
                    if tx.send(m).is_err() || done {
                        break;
                    }
                }
                None => break,
            }
        })
        .ok();
    // The 101 response mentions a subprotocol only if offered; see ws.rs.

    let frame_period = Duration::from_millis(8);
    let mut pending: Vec<u8> = Vec::new();
    loop {
        // Pump video (timing-gated inside the session; cheap when the screen is static) and audio
        // (only when the client opted in with AudioReq).
        session.pump_video(&mut link);
        session.pump_audio(&mut link);
        match rx.recv_timeout(frame_period) {
            Ok(WsMessage::Binary(data)) | Ok(WsMessage::Text(data)) => {
                pending.extend_from_slice(&data);
                if pending.len() > MAX_FRAME_LEN * 2 {
                    break;
                }
                if !feed_pending(&mut session, &mut link, &mut pending) {
                    break;
                }
            }
            Ok(WsMessage::Ping(p)) => {
                let mut g = out.lock().unwrap_or_else(|e| e.into_inner());
                let _ = ws::write_frame(&mut g, 0xA, &p);
            }
            Ok(WsMessage::Pong(_)) => {}
            Ok(WsMessage::Close) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    session.on_close();
    {
        let mut g = out.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ws::write_frame(&mut g, 0x8, &[]);
        let _ = g.flush();
        // Wake the reader thread (it may be blocked in `read_message` on its cloned handle) and
        // release the fd promptly instead of waiting for the peer to close.
        let _ = g.shutdown(std::net::Shutdown::Both);
    }
}

/// Build the `CtrlConfig` for a VM from defaults + optional token.
pub(crate) fn default_config(token: &str) -> CtrlConfig {
    CtrlConfig {
        control_token: token.to_string(),
        server_name: "easy-hypervisor".to_string(),
        tile: 64,
        default_fps: 30,
        default_bitrate: 8_000_000,
        codec: 0, // auto: H.264 when built with ctrl-h264, else raw BGRA
        keyint: 60,
    }
}

/// Resolve the ehctrl listen endpoint + token from CLI overrides and `[display] ctrl` config.
pub(crate) fn resolve_endpoint(
    cli_listen: Option<&str>,
    cli_token: &str,
    display: Option<&easy_hypervisor_config::Display>,
) -> Option<(String, String)> {
    let listen = cli_listen
        .map(|s| s.to_string())
        .or_else(|| display.and_then(|d| d.ctrl.clone()))?;
    let token = if !cli_token.is_empty() {
        cli_token.to_string()
    } else {
        display.and_then(|d| d.ctrl_token.clone()).unwrap_or_default()
    };
    Some((listen, token))
}

/// Start the ehctrl listener for an arbitrary `CtrlBackend` (in-process VM, child VM, or a
/// superviser-side backend that relays to a child over IPC).
pub(crate) fn start_listener(
    listen: &str,
    backend: Arc<dyn CtrlBackend>,
    token: &str,
    server_name: &str,
) -> std::io::Result<std::net::SocketAddr> {
    let mut cfg = default_config(token);
    cfg.server_name = server_name.to_string();
    spawn_ctrl_listener(listen, backend, cfg)
}

/// Start a dedicated `--ctrl-listen <addr>` server for one VM backend. `GET /ctrl` upgrades to a
/// control session; `GET /ctrl-ui` serves the minimal browser UI.
pub(crate) fn spawn_ctrl_listener(listen: &str, backend: Arc<dyn CtrlBackend>, cfg: CtrlConfig) -> std::io::Result<std::net::SocketAddr> {
    let l = TcpListener::bind(listen)?;
    let addr = l.local_addr()?;
    std::thread::spawn(move || {
        for stream in l.incoming() {
            let Ok(mut s) = stream else { continue };
            let backend = backend.clone();
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                let (head, leftover) = match read_http_head(&mut s) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let first = head.split("\r\n").next().unwrap_or("");
                let path = first.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("");
                if path == "/ctrl-ui" || path == "/ctrl" && !head.to_ascii_lowercase().contains("upgrade: websocket") {
                    let body = CTRL_UI_HTML.as_bytes();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(body);
                    return;
                }
                let Some(req) = ws::parse_upgrade(&head) else {
                    let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                };
                if req.path != "/ctrl" {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                let _ = leftover; // clients wait for the 101 before sending frames
                let _ = s.set_read_timeout(None);
                serve_ws_session(s, &req, backend, cfg);
            });
        }
    });
    Ok(addr)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_endpoint_prefers_cli_over_config() {
        let d = easy_hypervisor_config::Display {
            device: easy_hypervisor_config::DisplayDevice::VirtioGpu,
            vnc: None,
            ctrl: Some("127.0.0.1:18080".into()),
            ctrl_token: Some("cfg".into()),
            width: 1024,
            height: 768,
            vga_compat: false,
            vgabios: None,
            backend: "in-process".into(),
            socket: None,
            ramfb: false,
            sercon: false,
        };
        let (a, t) = resolve_endpoint(Some("127.0.0.1:19000"), "cli", Some(&d)).unwrap();
        assert_eq!(a, "127.0.0.1:19000");
        assert_eq!(t, "cli");
        let (a, t) = resolve_endpoint(None, "", Some(&d)).unwrap();
        assert_eq!(a, "127.0.0.1:18080");
        assert_eq!(t, "cfg");
        assert!(resolve_endpoint(None, "tok", None).is_none());
        assert!(resolve_endpoint(Some("127.0.0.1:1"), "", Some(&d)).is_some());
    }
}
