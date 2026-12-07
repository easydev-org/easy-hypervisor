// Copyright © 2025 easydev-org
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
//! A minimal built-in VNC (RFB 3.8) server that displays the virtio-gpu framebuffer.
//!
//! Ported from easyemu's proven VNC backend. Scope: RFB 3.8, Security=None, Raw encoding — enough for
//! vncviewer / TigerVNC / noVNC. It reads the shared BGRA framebuffer that the GPU device publishes and
//! sends full-frame updates on client request. Pointer/key events are pushed onto a shared input queue
//! that the virtio-input device drains (see `Gpu::input_queue`).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use log::{debug, warn};

use crate::gpu::SharedFb;

/// A Linux input event, matching `struct virtio_input_event`.
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: u32,
}

impl InputEvent {
    pub fn key(code: u16, down: bool) -> Self {
        InputEvent { type_: 0x01, code, value: if down { 1 } else { 0 } }
    }
    pub fn syn() -> Self {
        InputEvent { type_: 0x00, code: 0, value: 0 }
    }
    pub fn abs(code: u16, v: u32) -> Self {
        InputEvent { type_: 0x03, code, value: v }
    }
}

pub type InputQueue = Arc<Mutex<VecDeque<InputEvent>>>;

/// Spawn a VNC server on `listen` serving `fb`. `wake` is called after input is queued so the input
/// device can be nudged (if any). Returns the bound address.
pub fn spawn(
    listen: &str,
    fb: SharedFb,
    input: InputQueue,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(listen)?;
    let addr = listener.local_addr()?;
    std::thread::Builder::new()
        .name("vnc".into())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let fb = fb.clone();
                        let input = input.clone();
                        let wake = wake.clone();
                        std::thread::spawn(move || {
                            if let Err(e) = serve(s, fb, input, wake) {
                                debug!("vnc client disconnected: {e}");
                            }
                        });
                    }
                    Err(e) => warn!("vnc accept failed: {e}"),
                }
            }
        })?;
    Ok(addr)
}

fn serve(
    mut s: TcpStream,
    fb: SharedFb,
    input: InputQueue,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n")?;
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver)?;

    s.write_all(&[1, 1])?; // 1 security type: None
    let mut chosen = [0u8; 1];
    s.read_exact(&mut chosen)?;
    s.write_all(&0u32.to_be_bytes())?; // SecurityResult OK

    let mut shared = [0u8; 1];
    s.read_exact(&mut shared)?; // ClientInit

    let (w, h) = {
        let fb = fb.lock().unwrap_or_else(|e| e.into_inner());
        (fb.width.max(1), fb.height.max(1))
    };
    s.write_all(&(w as u16).to_be_bytes())?;
    s.write_all(&(h as u16).to_be_bytes())?;
    s.write_all(&[32, 24, 0, 1])?; // bpp, depth, big-endian, true-colour
    s.write_all(&[0, 255, 0, 255, 0, 255])?; // rmax,gmax,bmax
    s.write_all(&[16, 8, 0])?; // rshift,gshift,bshift
    s.write_all(&[0, 0, 0])?; // padding
    let name = b"easyemu-ch";
    s.write_all(&(name.len() as u32).to_be_bytes())?;
    s.write_all(name)?;

    let mut prev_buttons: u8 = 0;
    loop {
        let mut mtype = [0u8; 1];
        if s.read_exact(&mut mtype).is_err() {
            return Ok(());
        }
        match mtype[0] {
            0 => {
                let mut buf = [0u8; 3 + 16];
                s.read_exact(&mut buf)?;
            }
            2 => {
                let mut p = [0u8; 1];
                s.read_exact(&mut p)?;
                let mut c = [0u8; 2];
                s.read_exact(&mut c)?;
                let n = u16::from_be_bytes(c) as usize;
                let mut enc = vec![0u8; n * 4];
                s.read_exact(&mut enc)?;
            }
            3 => {
                let mut req = [0u8; 9];
                s.read_exact(&mut req)?;
                send_framebuffer(&mut s, &fb)?;
            }
            4 => {
                let mut k = [0u8; 7];
                s.read_exact(&mut k)?;
                let down = k[0] != 0;
                let keysym = u32::from_be_bytes([k[3], k[4], k[5], k[6]]);
                if let Some(code) = keysym_to_keycode(keysym) {
                    let mut q = input.lock().unwrap_or_else(|e| e.into_inner());
                    q.push_back(InputEvent::key(code, down));
                    q.push_back(InputEvent::syn());
                    drop(q);
                    wake();
                }
            }
            5 => {
                let mut p = [0u8; 5];
                s.read_exact(&mut p)?;
                let button_mask = p[0];
                let (w, h) = {
                    let f = fb.lock().unwrap_or_else(|e| e.into_inner());
                    (f.width.max(1), f.height.max(1))
                };
                let x = u16::from_be_bytes([p[1], p[2]]) as u32;
                let y = u16::from_be_bytes([p[3], p[4]]) as u32;
                let ax = (x.min(w - 1) * 32767) / (w - 1).max(1);
                let ay = (y.min(h - 1) * 32767) / (h - 1).max(1);
                let mut q = input.lock().unwrap_or_else(|e| e.into_inner());
                q.push_back(InputEvent::abs(0x00, ax));
                q.push_back(InputEvent::abs(0x01, ay));
                for (bit, code) in [(1u8, 0x110u16), (2u8, 0x112u16), (4u8, 0x111u16)] {
                    let now = button_mask & bit != 0;
                    let was = prev_buttons & bit != 0;
                    if now != was {
                        q.push_back(InputEvent::key(code, now));
                    }
                }
                prev_buttons = button_mask;
                q.push_back(InputEvent::syn());
                drop(q);
                wake();
            }
            6 => {
                let mut h = [0u8; 7];
                s.read_exact(&mut h)?;
                let n = u32::from_be_bytes([h[3], h[4], h[5], h[6]]) as usize;
                let mut t = vec![0u8; n];
                s.read_exact(&mut t)?;
            }
            _ => return Ok(()),
        }
    }
}

fn send_framebuffer(s: &mut TcpStream, fb: &SharedFb) -> std::io::Result<()> {
    let (pixels, w, h) = {
        let fb = fb.lock().unwrap_or_else(|e| e.into_inner());
        (fb.pixels.clone(), fb.width, fb.height)
    };
    {
        static C: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let c = C.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if c % 20 == 0 {
            let nz = pixels.iter().filter(|&&b| b != 0).count();
            eprintln!("EASYVNC send: {}x{} len={} nz={} ptr={:p}", w, h, pixels.len(), nz, Arc::as_ptr(fb));
        }
    }
    s.write_all(&[0u8, 0, 0, 1])?; // FramebufferUpdate, 1 rect
    s.write_all(&0u16.to_be_bytes())?;
    s.write_all(&0u16.to_be_bytes())?;
    s.write_all(&(w as u16).to_be_bytes())?;
    s.write_all(&(h as u16).to_be_bytes())?;
    s.write_all(&0i32.to_be_bytes())?; // Raw
    let need = (w as usize) * (h as usize) * 4;
    if pixels.len() >= need {
        s.write_all(&pixels[..need])?;
    } else {
        s.write_all(&pixels)?;
        s.write_all(&vec![0u8; need - pixels.len()])?;
    }
    s.flush()
}

/// X11 keysym -> Linux input keycode (QWERTY hardware order, explicit table). Enough for a desktop.
fn keysym_to_keycode(keysym: u32) -> Option<u16> {
    let code = match keysym {
        0x61 => 30, 0x62 => 48, 0x63 => 46, 0x64 => 32, 0x65 => 18, 0x66 => 33, 0x67 => 34,
        0x68 => 35, 0x69 => 23, 0x6a => 36, 0x6b => 37, 0x6c => 38, 0x6d => 50, 0x6e => 49,
        0x6f => 24, 0x70 => 25, 0x71 => 16, 0x72 => 19, 0x73 => 31, 0x74 => 20, 0x75 => 22,
        0x76 => 47, 0x77 => 17, 0x78 => 45, 0x79 => 21, 0x7a => 44,
        0x41 => 30, 0x42 => 48, 0x43 => 46, 0x44 => 32, 0x45 => 18, 0x46 => 33, 0x47 => 34,
        0x48 => 35, 0x49 => 23, 0x4a => 36, 0x4b => 37, 0x4c => 38, 0x4d => 50, 0x4e => 49,
        0x4f => 24, 0x50 => 25, 0x51 => 16, 0x52 => 19, 0x53 => 31, 0x54 => 20, 0x55 => 22,
        0x56 => 47, 0x57 => 17, 0x58 => 45, 0x59 => 21, 0x5a => 44,
        0x31..=0x39 => 2 + (keysym - 0x31) as u16,
        0x30 => 11,
        0x20 => 57, 0x0d => 28, 0xff0d => 28, 0xff8d => 96, 0xff0a => 28,
        0x09 => 15, 0xff09 => 15, 0x1b => 1, 0xff1b => 1, 0x08 => 14, 0xff08 => 14,
        0x2d => 12, 0x3d => 13, 0x5b => 26, 0x5d => 27, 0x5c => 43, 0x3b => 39, 0x27 => 40,
        0x60 => 41, 0x2c => 51, 0x2e => 52, 0x2f => 53,
        0xffe1 => 42, 0xffe2 => 54, 0xffe3 => 29, 0xffe4 => 97, 0xffe9 => 56, 0xffea => 100,
        0xffe5 => 58,
        0xffeb => 125, 0xffec => 126, 0xffe7 => 125, 0xffe8 => 126,
        0xffbe => 59, 0xffbf => 60, 0xffc0 => 61, 0xffc1 => 62, 0xffc2 => 63, 0xffc3 => 64,
        0xffc4 => 65, 0xffc5 => 66, 0xffc6 => 67, 0xffc7 => 68, 0xffc8 => 87, 0xffc9 => 88,
        0xff51 => 105, 0xff52 => 103, 0xff53 => 106, 0xff54 => 108,
        0xff50 => 102, 0xff57 => 107, 0xff55 => 104, 0xff56 => 109, 0xffff => 111,
        _ => return None,
    };
    Some(code)
}
