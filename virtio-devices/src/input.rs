// Copyright © 2025 easydev-org
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
//
//! A virtio-input device (virtio 1.2 chapter 5.8), keyboard or absolute tablet, fed from the built-in
//! VNC input queue. Ported from easyemu's proven virtio-input core to CH's VirtioDevice transport.
//!
//! The guest posts empty buffers on the event virtqueue (queue 0); the device fills each with one or
//! more `struct virtio_input_event { u16 type; u16 code; u32 value; }` ONLY when it has events, leaving
//! unmet buffers pending. It keeps its own avail cursor and advances it only for buffers it fills.
//! Events arrive on a shared input queue; an eventfd (written by the VNC server) wakes the worker.

use std::collections::VecDeque;
use std::io;
use std::ops::Deref;
use std::os::unix::io::AsRawFd;
use std::result;
use std::sync::{Arc, Mutex};

use event_monitor::event;
use seccompiler::SeccompAction;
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
use crate::vnc::{InputEvent, InputQueue};
use crate::{ActivateError, GuestMemory, VirtioInterrupt, VirtioInterruptType};

const QUEUE_SIZE: u16 = 64;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE, QUEUE_SIZE]; // 0=event (dev->guest), 1=status (guest->dev)
const EVENT_QUEUE: u16 = 0;
const EVENT_AVAIL: u16 = EPOLL_HELPER_EVENT_LAST + 1;
const INPUT_WAKE: u16 = EPOLL_HELPER_EVENT_LAST + 2;

// virtio_input_config selectors
const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_SERIAL: u8 = 0x02;
const CFG_ID_DEVIDS: u8 = 0x03;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const EV_REP: u16 = 0x14;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const ABS_MAX: i32 = 0x7fff;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InputKind {
    Keyboard,
    Tablet,
}

pub struct Input {
    common: VirtioCommon,
    id: String,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    kind: InputKind,
    queue: InputQueue,
    select: u8,
    subsel: u8,
    // Shared with the worker so the VNC server can wake it. Created in new(), the read end is cloned
    // into the worker and the write end is handed to VNC via `wake_evt()`.
    wake_evt: Arc<EventFd>,
}

struct InputEpollHandler {
    mem: GuestMemory,
    queue: Queue,
    queue_evt: EventFd,
    wake_evt: EventFd,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    kill_evt: EventFd,
    pause_evt: EventFd,
    kind: InputKind,
    shared: InputQueue,
    pending: VecDeque<InputEvent>,
    last_avail: u16,
}

impl Input {
    pub fn new(
        id: String,
        kind: InputKind,
        shared: InputQueue,
        wake_evt: Arc<EventFd>,
        access_platform_enabled: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
    ) -> io::Result<Input> {
        let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;
        if access_platform_enabled {
            avail_features |= 1u64 << super::VIRTIO_F_ACCESS_PLATFORM;
        }
        Ok(Input {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Input as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features: 0,
                min_queues: 2,
                ..VirtioCommon::new(false)?
            },
            id,
            seccomp_action,
            exit_evt,
            kind,
            queue: shared,
            select: 0,
            subsel: 0,
            wake_evt,
        })
    }

    /// The write end of the wake eventfd, for the VNC server to signal new input.
    pub fn wake_evt(&self) -> Arc<EventFd> {
        self.wake_evt.clone()
    }

    fn config_bytes(&self) -> [u8; 136] {
        let mut c = [0u8; 136];
        c[0] = self.select;
        c[1] = self.subsel;
        let u = &mut c[8..];
        match self.select {
            CFG_ID_NAME => {
                let name = match self.kind {
                    InputKind::Keyboard => b"easyemu-keyboard".as_slice(),
                    InputKind::Tablet => b"easyemu-tablet".as_slice(),
                };
                let n = name.len().min(127);
                u[..n].copy_from_slice(&name[..n]);
                c[2] = (n + 1) as u8;
            }
            CFG_ID_SERIAL => {
                let s = b"easyemu";
                u[..s.len()].copy_from_slice(s);
                c[2] = (s.len() + 1) as u8;
            }
            CFG_ID_DEVIDS => {
                u[..8].copy_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
                c[2] = 8;
            }
            CFG_PROP_BITS => c[2] = 0,
            CFG_EV_BITS => {
                let mut bm = [0u8; 128];
                let nbytes: u8 = match self.subsel as u16 {
                    EV_KEY => match self.kind {
                        InputKind::Keyboard => {
                            for b in bm.iter_mut() {
                                *b = 0xff;
                            }
                            128
                        }
                        InputKind::Tablet => {
                            let mut set = |code: u16| bm[(code / 8) as usize] |= 1u8 << (code % 8);
                            for &code in &[
                                0x110u16, 0x111, 0x112, 0x115, 0x116, 0x113, 0x114, 0x14a,
                            ] {
                                set(code);
                            }
                            42
                        }
                    },
                    EV_REP => 1,
                    EV_ABS if self.kind == InputKind::Tablet => {
                        bm[(ABS_X / 8) as usize] |= 1 << (ABS_X % 8);
                        bm[(ABS_Y / 8) as usize] |= 1 << (ABS_Y % 8);
                        8
                    }
                    EV_REL if self.kind != InputKind::Tablet => {
                        bm[(REL_X / 8) as usize] |= 1 << (REL_X % 8);
                        bm[(REL_Y / 8) as usize] |= 1 << (REL_Y % 8);
                        8
                    }
                    _ => 0,
                };
                if nbytes > 0 {
                    u[..128].copy_from_slice(&bm);
                }
                c[2] = nbytes;
            }
            CFG_ABS_INFO if self.kind == InputKind::Tablet => {
                if self.subsel == ABS_X as u8 || self.subsel == ABS_Y as u8 {
                    u[0..4].copy_from_slice(&0i32.to_le_bytes());
                    u[4..8].copy_from_slice(&ABS_MAX.to_le_bytes());
                    c[2] = 20;
                }
            }
            _ => c[2] = 0,
        }
        c
    }
}

impl VirtioDevice for Input {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }
    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }
    fn features(&self) -> u64 {
        self.common.avail_features
    }
    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }
    fn config_size(&self) -> Option<u64> {
        Some(136)
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cfg = self.config_bytes();
        let o = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = cfg.get(o + k).copied().unwrap_or(0);
        }
    }
    fn write_config(&mut self, offset: u64, data: &[u8]) {
        // virtio_input_config.select (@0) and .subsel (@1) are writable by the driver.
        match offset {
            0 => {
                if let Some(&b) = data.first() {
                    self.select = b;
                }
            }
            1 => {
                if let Some(&b) = data.first() {
                    self.subsel = b;
                }
            }
            _ => {}
        }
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
        let (_, event_queue, event_evt) = queues.remove(0);

        let wake_evt = self
            .wake_evt
            .try_clone()
            .map_err(|_| ActivateError::BadActivate)?;

        let mut handler = InputEpollHandler {
            mem,
            queue: event_queue,
            queue_evt: event_evt,
            wake_evt,
            interrupt_cb: Arc::clone(&interrupt_cb),
            kill_evt,
            pause_evt,
            kind: self.kind,
            shared: self.queue.clone(),
            pending: VecDeque::new(),
            last_avail: 0,
        };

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

impl Pausable for Input {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.common.pause()
    }
    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.common.resume()
    }
}
impl Snapshottable for Input {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&0u32)
    }
}
impl Transportable for Input {}
impl Migratable for Input {}

impl InputEpollHandler {
    fn pull_shared(&mut self) {
        let mut q = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(ev) = q.pop_front() {
            self.pending.push_back(ev);
        }
    }

    fn flush(&mut self) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let mut posted = false;
        while !self.pending.is_empty() {
            let Some(mut desc_chain) = self.queue.pop_descriptor_chain(self.mem.memory()) else {
                break;
            };
            let head = desc_chain.head_index();
            let mut written = 0u32;
            let mut wrote = false;
            while let Some(d) = desc_chain.next() {
                if !d.is_write_only() {
                    continue;
                }
                let cap = (d.len() / 8) * 8;
                let mut off = 0u32;
                while off + 8 <= cap {
                    if self.pending.is_empty() {
                        break;
                    }
                    let ev = self.pending.pop_front().unwrap();
                    let mut rec = [0u8; 8];
                    rec[0..2].copy_from_slice(&ev.type_.to_le_bytes());
                    rec[2..4].copy_from_slice(&ev.code.to_le_bytes());
                    rec[4..8].copy_from_slice(&ev.value.to_le_bytes());
                    if desc_chain
                        .memory()
                        .write_slice(&rec, GuestAddress(d.addr().0 + off as u64))
                        .is_err()
                    {
                        break;
                    }
                    off += 8;
                    written += 8;
                    wrote = true;
                }
                if self.pending.is_empty() {
                    break;
                }
            }
            if wrote {
                let _ = self.queue.add_used(desc_chain.memory(), head, written);
                posted = true;
            } else {
                // No room left in this chain (no events) — stop; it stays pending with the guest.
                break;
            }
            if self.pending.is_empty() {
                break;
            }
        }
        posted
    }

    fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.queue_evt.as_raw_fd(), EVENT_AVAIL)?;
        helper.add_event(self.wake_evt.as_raw_fd(), INPUT_WAKE)?;
        helper.run(pause_common, self)?;
        Ok(())
    }
}

impl EpollHelperHandler for InputEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev = event.data as u16;
        match ev {
            EVENT_AVAIL => {
                let _ = self.queue_evt.read();
                self.pull_shared();
                if self.flush() {
                    let _ = self
                        .interrupt_cb
                        .trigger(VirtioInterruptType::Queue(EVENT_QUEUE));
                }
            }
            INPUT_WAKE => {
                let _ = self.wake_evt.read();
                self.pull_shared();
                if self.flush() {
                    let _ = self
                        .interrupt_cb
                        .trigger(VirtioInterruptType::Queue(EVENT_QUEUE));
                }
            }
            _ => {
                return Err(EpollHelperError::HandleEvent(anyhow::anyhow!(
                    "unexpected input event {ev}"
                )));
            }
        }
        let _ = &self.kind;
        Ok(())
    }
}
