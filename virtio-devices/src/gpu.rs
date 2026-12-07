// Copyright © 2025 easydev-org
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
//! A virtio-gpu device (virtio 1.2 chapter 5.7), 2D subset, for easyemu-ch.
//!
//! Cloud Hypervisor itself ships no display device; this adds the minimal virtio-gpu that a Linux
//! guest with `virtio_gpu` + a framebuffer console (or a Wayland/X compositor over DRM) drives. It
//! models the *control* queue (GET_DISPLAY_INFO / RESOURCE_CREATE_2D / ATTACH_BACKING /
//! TRANSFER_TO_HOST_2D / SET_SCANOUT / RESOURCE_FLUSH / GET_EDID) and the *cursor* queue (accepted and
//! drained). The composed scanout is published to a shared BGRA framebuffer that a display backend
//! (VNC, added later) can read from another thread.
//!
//! The command logic is ported from easyemu's proven virtio-gpu core; only the transport glue (CH's
//! ActivateContext, per-queue virtio_queue::Queue, and VirtioInterrupt) is new.

use std::collections::BTreeMap;
use std::io;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::result;
use std::sync::{Arc, Mutex};

use event_monitor::event;
use seccompiler::SeccompAction;
use anyhow;
use virtio_queue::{Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestAddressSpace, GuestMemoryBackend};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vm_virtio::AccessPlatform;
use vmm_sys_util::eventfd::EventFd;

use super::{
    ActivateResult, EPOLL_HELPER_EVENT_LAST, EpollHelper, EpollHelperError, EpollHelperHandler,
    VIRTIO_F_VERSION_1, VirtioCommon, VirtioDevice, VirtioDeviceType,
};
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;
use crate::{ActivateError, GuestMemory, VirtioInterrupt, VirtioInterruptType};

const QUEUE_SIZE: u16 = 256;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE, QUEUE_SIZE]; // control, cursor
const CONTROL_QUEUE: u16 = 0;
const CURSOR_QUEUE: u16 = 1;

const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
const CURSOR_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;

const DEFAULT_W: u32 = 1024;
const DEFAULT_H: u32 = 768;
const MAX_SCANOUTS: usize = 1;

// virtio-gpu control commands (virtio 1.2 5.7.6).
const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const CMD_GET_EDID: u32 = 0x010a;
const CMD_GET_CAPSET: u32 = 0x0109;
const CMD_GET_CAPSET_INFO: u32 = 0x0108;
// RESOURCE_UNREF is 0x0102 (virtio-gpu spec, linux/virtio_gpu.h VIRTIO_GPU_CMD_RESOURCE_UNREF).
// It was incorrectly 0x0109 (which is GET_CAPSET), so every unref answered ERR_UNSPEC — that is the
// `command 0x102` ERROR in dmesg on every X server start.
const CMD_RESOURCE_UNREF: u32 = 0x0102;

// response types
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_EDID: u32 = 0x1104;
const RESP_ERR_UNSPEC: u32 = 0x1200;
const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;
const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;

// feature bits
const GPU_F_EDID: u32 = 3;

struct Resource2D {
    width: u32,
    height: u32,
    backing: Vec<(u64, u32)>,
    pixels: Vec<u8>,
    stride: u32,
}

/// The composed framebuffer shared with a display backend (VNC).
#[derive(Clone, Default)]
pub struct Framebuffer {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub generation: u64,
}
pub type SharedFb = Arc<Mutex<Framebuffer>>;

pub struct Gpu {
    common: VirtioCommon,
    id: String,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    fb: SharedFb,
}

struct GpuEpollHandler {
    mem: GuestMemory,
    control: Queue,
    control_evt: EventFd,
    cursor: Queue,
    cursor_evt: EventFd,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    kill_evt: EventFd,
    pause_evt: EventFd,
    resources: BTreeMap<u32, Resource2D>,
    scanouts: [u32; MAX_SCANOUTS],
    fb: SharedFb,
    fb_w: u32,
    fb_h: u32,
}

impl Gpu {
    pub fn new(
        id: String,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
    ) -> io::Result<Gpu> {
        let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;
        if access_platform_enabled {
            avail_features |= 1u64 << super::VIRTIO_F_ACCESS_PLATFORM;
        }
        Ok(Gpu {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Gpu as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features: 0,
                // The virtio-gpu spec makes the CURSOR queue OPTIONAL: a 2D framebuffer (a GOP /
                // fbcon, and the UEFI firmware's VirtioGpuDxe) drives the control queue only. Requiring
                // 2 queues here rejected that activation ("Enabled 1 queues but the device requires at
                // least 2") and the UEFI GOP never came up. activate() already tolerates a missing
                // cursor queue (it synthesises one), so the minimum is 1 (control).
                min_queues: 1,
                ..VirtioCommon::new(false)?
            },
            id,
            seccomp_action,
            exit_evt,
            fb: Arc::new(Mutex::new(Framebuffer {
                pixels: vec![0u8; (DEFAULT_W * DEFAULT_H * 4) as usize],
                width: DEFAULT_W,
                height: DEFAULT_H,
                generation: 0,
            })),
        })
    }

    /// Shared framebuffer for a display backend (VNC) to read from another thread.
    pub fn shared_fb(&self) -> SharedFb {
        eprintln!("EASYFB shared_fb ptr={:p}", Arc::as_ptr(&self.fb));
        self.fb.clone()
    }
}

impl VirtioDevice for Gpu {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }
    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }
    fn features(&self) -> u64 {
        // 2D only; do NOT advertise EDID (the guest fetches EDID and our minimal response tripped a
        // NULL deref in virtio_gpu_init; 2D/scanout does not need it).
        self.common.avail_features
    }
    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }
    fn config_size(&self) -> Option<u64> {
        // struct virtio_gpu_config { u32 events_read; u32 events_clear; u32 num_scanouts; u32 num_capsets; }
        Some(16)
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        // events_read=0, events_clear=0, num_scanouts=MAX_SCANOUTS(1), num_capsets=0.
        let mut cfg = [0u8; 16];
        cfg[8..12].copy_from_slice(&(MAX_SCANOUTS as u32).to_le_bytes());
        let o = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = cfg.get(o + k).copied().unwrap_or(0);
        }
    }

    fn write_config(&mut self, _offset: u64, _data: &[u8]) {
        // events_clear writes: ignore (no async events emitted).
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let (_, control, control_evt) = queues.remove(0);
        let (_, cursor, cursor_evt) = if !queues.is_empty() {
            queues.remove(0)
        } else {
            (
                1u16,
                Queue::new(QUEUE_SIZE).map_err(|_| ActivateError::BadActivate)?,
                EventFd::new(libc::EFD_NONBLOCK).map_err(|_| ActivateError::BadActivate)?,
            )
        };

        let mut handler = GpuEpollHandler {
            mem,
            control,
            control_evt,
            cursor,
            cursor_evt,
            interrupt_cb: Arc::clone(&interrupt_cb),
            kill_evt,
            pause_evt,
            resources: BTreeMap::new(),
            scanouts: [0; MAX_SCANOUTS],
            fb: self.fb.clone(),
            fb_w: DEFAULT_W,
            fb_h: DEFAULT_H,
        };
        eprintln!("EASYFB activate handler ptr={:p}", Arc::as_ptr(&handler.fb));

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioGpu,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;
        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();
    }
    fn set_access_platform(&mut self, access_platform: Arc<dyn AccessPlatform>) {
        self.common.set_access_platform(access_platform);
    }
    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }
}

impl Pausable for Gpu {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.common.pause()
    }
    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.common.resume()
    }
}
impl Snapshottable for Gpu {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&0u32)
    }
}
impl Transportable for Gpu {}
impl Migratable for Gpu {}

impl GpuEpollHandler {
    fn process_control(&mut self) -> bool {
        let mut used = false;
        while let Some(mut desc_chain) = self.control.pop_descriptor_chain(self.mem.memory()) {
            let head = desc_chain.head_index();
            // Gather the device-readable bytes (header + any payload) across descriptors.
            let mut cmd = Vec::new();
            let mut resp_desc: Option<(u64, u32)> = None;
            while let Some(d) = desc_chain.next() {
                if d.is_write_only() {
                    resp_desc = Some((d.addr().0, d.len()));
                    break;
                }
                let mut chunk = vec![0u8; d.len() as usize];
                if desc_chain.memory().read_slice(&mut chunk, d.addr()).is_err() {
                    break;
                }
                cmd.extend_from_slice(&chunk);
            }
            let mut used_len = 0u32;
            if let Some(resp) = self.handle_cmd(&cmd) {
                if let Some((addr, len)) = resp_desc {
                    let n = resp.len().min(len as usize);
                    let _ = desc_chain
                        .memory()
                        .write_slice(&resp[..n], GuestAddress(addr));
                    used_len = n as u32;
                }
            }
            let _ = self.control.add_used(desc_chain.memory(), head, used_len);
            used = true;
        }
        used
    }

    fn handle_cmd(&mut self, cmd: &[u8]) -> Option<Vec<u8>> {
        if cmd.len() < 4 {
            return None;
        }
        let typ = u32::from_le_bytes([cmd[0], cmd[1], cmd[2], cmd[3]]);
        let le32 = |b: &[u8], o: usize| -> u32 {
            u32::from_le_bytes([
                b.get(o).copied().unwrap_or(0),
                b.get(o + 1).copied().unwrap_or(0),
                b.get(o + 2).copied().unwrap_or(0),
                b.get(o + 3).copied().unwrap_or(0),
            ])
        };
        let le64 = |b: &[u8], o: usize| -> u64 {
            u64::from_le_bytes([
                b.get(o).copied().unwrap_or(0),
                b.get(o + 1).copied().unwrap_or(0),
                b.get(o + 2).copied().unwrap_or(0),
                b.get(o + 3).copied().unwrap_or(0),
                b.get(o + 4).copied().unwrap_or(0),
                b.get(o + 5).copied().unwrap_or(0),
                b.get(o + 6).copied().unwrap_or(0),
                b.get(o + 7).copied().unwrap_or(0),
            ])
        };
        let mut resp = vec![0u8; 24];
        let ok_type = match typ {
            CMD_GET_DISPLAY_INFO => RESP_OK_DISPLAY_INFO,
            CMD_GET_EDID => RESP_OK_EDID,
            CMD_GET_CAPSET_INFO => RESP_OK_CAPSET_INFO,
            CMD_RESOURCE_CREATE_2D => {
                if cmd.len() >= 40 {
                    let rid = le32(cmd, 24);
                    let w = le32(cmd, 32);
                    let h = le32(cmd, 36);
                    let stride = w.saturating_mul(4);
                    self.resources.insert(
                        rid,
                        Resource2D {
                            width: w,
                            height: h,
                            backing: Vec::new(),
                            pixels: vec![0u8; (stride as usize).saturating_mul(h as usize)],
                            stride,
                        },
                    );
                    RESP_OK_NODATA
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_ATTACH_BACKING => {
                if cmd.len() >= 32 {
                    let rid = le32(cmd, 24);
                    let nr = le32(cmd, 28) as usize;
                    let mut backing = Vec::new();
                    for i in 0..nr {
                        let o = 32 + i * 16;
                        if o + 12 > cmd.len() {
                            break;
                        }
                        backing.push((le64(cmd, o), le32(cmd, o + 8)));
                    }
                    if let Some(r) = self.resources.get_mut(&rid) {
                        r.backing = backing;
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_RESOURCE_ID
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_DETACH_BACKING | CMD_RESOURCE_UNREF => {
                if cmd.len() >= 28 {
                    self.resources.remove(&le32(cmd, 24));
                    RESP_OK_NODATA
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_SET_SCANOUT => {
                if cmd.len() >= 48 {
                    let scanout = le32(cmd, 40) as usize;
                    let rid = le32(cmd, 44);
                    if scanout < MAX_SCANOUTS {
                        self.scanouts[scanout] = rid;
                        if let Some(r) = self.resources.get(&rid) {
                            let (w, h, px) = (r.width, r.height, r.pixels.clone());
                            self.publish(&px, w, h);
                        }
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_PARAMETER
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_TRANSFER_TO_HOST_2D => {
                if cmd.len() >= 56 {
                    let rid = le32(cmd, 48);
                    if let Some(r) = self.resources.get_mut(&rid) {
                        copy_backing_to_pixels(self.mem.memory(), r);
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_RESOURCE_ID
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_FLUSH => {
                if cmd.len() >= 44 {
                    let rid = le32(cmd, 40);
                    if self.scanouts[0] == rid {
                        if let Some(r) = self.resources.get(&rid) {
                            let (w, h, px) = (r.width, r.height, r.pixels.clone());
                            self.publish(&px, w, h);
                        }
                    }
                }
                RESP_OK_NODATA
            }
            _ => RESP_ERR_UNSPEC,
        };
        resp[0..4].copy_from_slice(&ok_type.to_le_bytes());
        if cmd.len() >= 24 {
            resp[4..8].copy_from_slice(&cmd[4..8]);
            resp[8..16].copy_from_slice(&cmd[8..16]);
            resp[16..20].copy_from_slice(&cmd[20..24]);
        }
        Some(self.full_response(typ, resp))
    }

    fn full_response(&self, typ: u32, mut hdr: Vec<u8>) -> Vec<u8> {
        match typ {
            CMD_GET_DISPLAY_INFO => {
                hdr.resize(24 + MAX_SCANOUTS * 24, 0);
                hdr[24 + 8..24 + 12].copy_from_slice(&self.fb_w.to_le_bytes());
                hdr[24 + 12..24 + 16].copy_from_slice(&self.fb_h.to_le_bytes());
                hdr[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes());
                hdr[0..4].copy_from_slice(&RESP_OK_DISPLAY_INFO.to_le_bytes());
                hdr
            }
            CMD_GET_EDID => {
                hdr.resize(24 + 8 + 1024, 0);
                hdr[0..4].copy_from_slice(&RESP_OK_EDID.to_le_bytes());
                hdr
            }
            CMD_GET_CAPSET_INFO => {
                hdr.resize(24 + 16, 0);
                hdr[0..4].copy_from_slice(&RESP_OK_CAPSET_INFO.to_le_bytes());
                hdr
            }
            _ => hdr,
        }
    }

    fn publish(&mut self, px: &[u8], w: u32, h: u32) {
        self.fb_w = w;
        self.fb_h = h;
        let mut fb = self.fb.lock().unwrap_or_else(|e| e.into_inner());
        fb.pixels.clear();
        fb.pixels.extend_from_slice(px);
        fb.width = w;
        fb.height = h;
        fb.generation = fb.generation.wrapping_add(1);
        eprintln!("EASYFB publish ptr={:p} {}x{} len={}", Arc::as_ptr(&self.fb), w, h, fb.pixels.len());
    }

    fn drain_cursor(&mut self) -> bool {
        let mut used = false;
        while let Some(mut desc_chain) = self.cursor.pop_descriptor_chain(self.mem.memory()) {
            let head = desc_chain.head_index();
            let _ = self.cursor.add_used(desc_chain.memory(), head, 0);
            used = true;
        }
        used
    }

    fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.control_evt.as_raw_fd(), QUEUE_AVAIL_EVENT)?;
        helper.add_event(self.cursor_evt.as_raw_fd(), CURSOR_AVAIL_EVENT)?;
        // [EASYHYPERVISOR] Poll periodically so guests that write the linear
        // framebuffer directly (without virtio-gpu TRANSFER_TO_HOST_2D/FLUSH,
        // e.g. NetBSD genfb) still make it to the shared VNC framebuffer.
        #[cfg(not(fuzzing))]
        {
            helper.run_with_timeout(pause_common, self, 33, false)?;
        }
        #[cfg(fuzzing)]
        {
            helper.run(pause_common, self)?;
        }
        Ok(())
    }
}

impl EpollHelperHandler for GpuEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        match ev_type {
            QUEUE_AVAIL_EVENT => {
                let _ = self.control_evt.read();
                if self.process_control() {
                    let _ = self
                        .interrupt_cb
                        .trigger(VirtioInterruptType::Queue(CONTROL_QUEUE));
                }
            }
            CURSOR_AVAIL_EVENT => {
                let _ = self.cursor_evt.read();
                if self.drain_cursor() {
                    let _ = self
                        .interrupt_cb
                        .trigger(VirtioInterruptType::Queue(CURSOR_QUEUE));
                }
            }
            _ => {
                return Err(EpollHelperError::HandleEvent(anyhow::anyhow!(
                    "unexpected gpu event {}",
                    ev_type
                )));
            }
        }
        Ok(())
    }

    // [EASYHYPERVISOR] Periodic repaint: copy the current scanout resource's
    // backing store (the guest's linear framebuffer) into the shared VNC
    // framebuffer. This lets guests that never issue TRANSFER_TO_HOST_2D/FLUSH
    // (NetBSD genfb, illumos) display their console. We only mark a new
    // generation when the pixels actually changed, to avoid needless VNC wakeups.
    fn handle_timeout(&mut self, _helper: &mut EpollHelper) -> result::Result<(), EpollHelperError> {
        let rid = self.scanouts[0];
        static ONCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let c = ONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if c % 60 == 0 {
            let rnz = self
                .resources
                .get(&rid)
                .map(|r| r.pixels.iter().filter(|&&b| b != 0).count())
                .unwrap_or(0);
            let f = self.fb.lock().unwrap_or_else(|e| e.into_inner());
            let fbnz = f.pixels.iter().filter(|&&b| b != 0).count();
            eprintln!(
                "EASYGPU: rid={rid} r_nz={rnz} fb_nz={fbnz} fb_len={} fb={}x{}",
                f.pixels.len(),
                f.width,
                f.height
            );
        }
        if rid == 0 {
            return Ok(());
        }
        if let Some(r) = self.resources.get_mut(&rid) {
            let old = r.pixels.clone();
            copy_backing_to_pixels(self.mem.memory(), r);
            if r.pixels != old {
                let (w, h, px) = (r.width, r.height, r.pixels.clone());
                self.publish(&px, w, h);
            }
        }
        Ok(())
    }
}

fn copy_backing_to_pixels<M>(mem: M, r: &mut Resource2D)
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    let mem = mem.deref();
    let mut written = 0usize;
    for &(addr, len) in &r.backing {
        if written >= r.pixels.len() {
            break;
        }
        let n = (len as usize).min(r.pixels.len() - written);
        if mem
            .read_slice(&mut r.pixels[written..written + n], GuestAddress(addr))
            .is_err()
        {
            break;
        }
        written += n;
    }
}
