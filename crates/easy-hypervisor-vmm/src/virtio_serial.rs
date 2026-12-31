//! virtio-serial + virtio-console (device id 3), following qemu's `virtio-serial-bus.c` /
//! `virtio-console.c` and the Linux `virtio_console` driver.
//!
//! Always uses the multiport layout: queue 0/1 = port 0 in/out, queue 2/3 = control in/out, and for
//! each port i >= 1 queue 2+2i / 3+2i = port i in/out. `max_nr_ports = N` in config space.
//!
//! Control protocol (struct virtio_console_control { id u32, event u16, value u16 }):
//!   guest -> host: DEVICE_READY(1), PORT_READY(1), PORT_OPEN(value)
//!   host -> guest: PORT_ADD(id) for every port after DEVICE_READY, then on PORT_READY:
//!                  CONSOLE_PORT(1) for console ports, PORT_NAME + name bytes, PORT_OPEN(1)
//! Data: guest writes to out_vq -> host backend; host reader bytes -> in_vq writable buffers.
//!
//! FEATURES: MULTIPORT (bit 1) + SIZE (bit 0, console geometry in config). No EMERG_WRITE.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

const VIRTIO_CONSOLE_F_SIZE: u32 = 0;
const VIRTIO_CONSOLE_F_MULTIPORT: u32 = 1;

const DEVICE_READY: u16 = 0;
const PORT_ADD: u16 = 1;
const PORT_READY: u16 = 3;
const CONSOLE_PORT: u16 = 4;
const RESIZE: u16 = 5;
const PORT_OPEN: u16 = 6;
const PORT_NAME: u16 = 7;

/// Shared state of a host unix-socket port: the accepted stream (if any) and host->guest bytes.
pub struct UnixPort {
    #[cfg(unix)]
    pub tx: Option<std::os::unix::net::UnixStream>,
    pub rx: Arc<Mutex<VecDeque<u8>>>,
    /// Per-VM wake callback (called by the reader thread when host bytes arrive).
    pub wake: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

/// Host side of one serial port.
pub enum SerialBackend {
    /// Console port: guest output is appended to the machine's serial sink.
    Console(Arc<Mutex<std::fs::File>>),
    /// Write-only file sink: the file is drained by a dedicated writer thread so the guest's
    /// serial write does not block on host filesystem I/O (the queue notify path only appends to
    /// an in-memory buffer). `File` is kept as a direct-write fallback for short-lived backends.
    File(std::fs::File),
    /// Async file sink: bytes are queued and a background thread writes them to the file.
    FileAsync(std::sync::Arc<FileSink>),
    /// Bidirectional unix socket: guest writes go to the accepted stream; host reads land in `rx`.
    Unix(Arc<Mutex<UnixPort>>),
}

/// Async file sink used by the `file:` serial backend: `write` appends to a queue and the
/// writer thread flushes it to the file, so a guest serial write never blocks on host I/O.
pub struct FileSink {
    q: Mutex<std::collections::VecDeque<Vec<u8>>>,
    cv: std::sync::Condvar,
    done: std::sync::atomic::AtomicBool,
    total: std::sync::atomic::AtomicU64,
}

impl FileSink {
    pub fn spawn(mut file: std::fs::File) -> std::sync::Arc<Self> {
        let sink = std::sync::Arc::new(FileSink {
            q: Mutex::new(std::collections::VecDeque::new()),
            cv: std::sync::Condvar::new(),
            done: std::sync::atomic::AtomicBool::new(false),
            total: std::sync::atomic::AtomicU64::new(0),
        });
        let s2 = sink.clone();
        std::thread::Builder::new()
            .name("ehyp-serial-file".into())
            .spawn(move || {
                use std::io::Write;
                loop {
                    let chunk = {
                        let mut q = s2.q.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(c) = q.pop_front() {
                                break Some(c);
                            }
                            if s2.done.load(std::sync::atomic::Ordering::Acquire) {
                                break None;
                            }
                            q = s2.cv.wait(q).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    match chunk {
                        Some(c) => {
                            let _ = file.write_all(&c);
                            s2.total.fetch_add(c.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                        None => {
                            let _ = file.flush();
                            break;
                        }
                    }
                }
            })
            .ok();
        sink
    }
    pub fn push(&self, data: &[u8]) {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).push_back(data.to_vec());
        self.cv.notify_one();
    }
    pub fn flush(&self) {
        // Best-effort: wait until the queue drains (used before shutdown/snapshot).
        let mut spins = 0;
        while !self.q.lock().unwrap_or_else(|e| e.into_inner()).is_empty() && spins < 10_000 {
            std::thread::sleep(std::time::Duration::from_micros(50));
            spins += 1;
        }
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        // Tell the writer thread to flush and exit (otherwise it would wait forever on the
        // condvar when the last Arc<FileSink> goes away at VM teardown).
        self.done.store(true, std::sync::atomic::Ordering::Release);
        self.cv.notify_all();
    }
}

impl SerialBackend {
    pub fn write(&mut self, data: &[u8]) {
        match self {
            SerialBackend::Console(f) => {
                if let Ok(mut f) = f.lock() {
                    let _ = f.write_all(data);
                    let _ = f.flush();
                }
            }
            SerialBackend::File(f) => {
                let _ = f.write_all(data);
            }
            SerialBackend::FileAsync(sink) => {
                sink.push(data);
            }
            SerialBackend::Unix(_p) => {
                #[cfg(unix)]
                if let Ok(mut g) = _p.lock() {
                    if let Some(s) = g.tx.as_mut() {
                        let _ = s.write_all(data);
                    }
                }
            }
        }
    }
    /// Drain pending host->guest bytes into `out` (up to `max`). Returns bytes appended.
    fn read_into(&self, out: &mut Vec<u8>, max: usize) -> usize {
        if let SerialBackend::Unix(p) = self {
            if let Ok(g) = p.lock() {
                if let Ok(mut q) = g.rx.lock() {
                    let n = q.len().min(max);
                    for _ in 0..n {
                        if let Some(b) = q.pop_front() {
                            out.push(b);
                        }
                    }
                    return n;
                }
            }
        }
        0
    }
}

/// Bind `path` as a unix-socket serial port: one connection at a time is accepted, its bytes are
/// queued for the guest (rx), and guest output is written back to the stream.
#[cfg(unix)]
pub fn unix_serial_backend(path: &str) -> std::io::Result<SerialBackend> {
    let _ = std::fs::remove_file(path);
    if let Some(d) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let port = Arc::new(Mutex::new(UnixPort {
        tx: None,
        rx: Arc::new(Mutex::new(VecDeque::new())),
        wake: Arc::new(Mutex::new(None)),
    }));
    let p = port.clone();
    std::thread::Builder::new()
        .name("ehyp-vserial-unix".into())
        .spawn(move || {
            use std::io::Read;
            for conn in listener.incoming() {
                let Ok(s) = conn else { break };
                let (rx, wake) = {
                    let g = p.lock().unwrap_or_else(|e| e.into_inner());
                    (g.rx.clone(), g.wake.clone())
                };
                let r = s.try_clone();
                {
                    let mut g = p.lock().unwrap_or_else(|e| e.into_inner());
                    g.tx = Some(s);
                }
                if let Ok(mut r) = r {
                    let mut buf = [0u8; 4096];
                    loop {
                        match r.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut q = rx.lock().unwrap_or_else(|e| e.into_inner());
                                q.extend(&buf[..n]);
                                drop(q);
                                if let Some(w) = wake.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                            }
                        }
                    }
                }
                let mut g = p.lock().unwrap_or_else(|e| e.into_inner());
                g.tx = None;
            }
        })?;
    Ok(SerialBackend::Unix(port))
}
#[cfg(not(unix))]
pub fn unix_serial_backend(path: &str) -> std::io::Result<SerialBackend> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("unix-socket serial port {path} is not supported on Windows; use backend = \"console\" or \"file:...\""),
    ))
}


/// One virtio-serial port.
pub struct SerialPort {
    pub name: String,
    pub is_console: bool,
    pub backend: SerialBackend,
    /// Bytes read from the host backend waiting for the guest to post in_vq buffers.
    pub rx_pending: VecDeque<u8>,
    /// Guest has opened the port (PORT_OPEN value=1).
    pub guest_open: bool,
    /// Guest is ready for the port (PORT_READY received).
    pub port_ready: bool,
}

/// virtio-serial core.
pub struct VirtioSerialCore {
    queues: Vec<Ring>,
    pub ports: Vec<SerialPort>,
    cols: u16,
    rows: u16,
    /// Control messages the host still needs to send to the guest (queued until c_ivq buffers exist).
    ctrl_out: VecDeque<Vec<u8>>,
    /// Guest posted control-in buffers? They are kept as pending writable descriptors.
    device_ready: bool,
    /// Set when ctrl-in packets were queued: the PCI transport should raise queue 2's vector.
    pub raise_ctrl_in: bool,
    /// P1-3 completion future fired when a host reader queues bytes for the guest.
    completion: crate::defer::EventSignal,
}

fn ctrl_packet(id: u32, event: u16, value: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&event.to_le_bytes());
    v.extend_from_slice(&value.to_le_bytes());
    v
}

impl VirtioSerialCore {
    /// Build a serial device with `ports` (at least one; port 0 is conventionally the console).
    /// Install the per-VM wake callback on every unix-socket serial port.
    pub fn set_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        let sig = self.completion.clone();
        let wake = Arc::new(move || { sig.signal(); wake(); }) as Arc<dyn Fn() + Send + Sync>;
        for p in self.ports.iter_mut() {
            if let SerialBackend::Unix(port) = &p.backend {
                *port.lock().unwrap_or_else(|e| e.into_inner()).wake.lock().unwrap_or_else(|e| e.into_inner()) = Some(wake.clone());
            }
        }
    }

    /// Completion future fired when a host reader queues bytes for the guest (P1-3).
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.completion.clone()
    }

    pub fn new(ports: Vec<SerialPort>, cols: u16, rows: u16) -> Self {
        let n = ports.len().max(1);
        let nq = (n + 1) * 2;
        VirtioSerialCore {
            queues: (0..nq).map(|_| Ring::new()).collect(),
            ports,
            cols,
            rows,
            ctrl_out: VecDeque::new(),
            device_ready: false,
            raise_ctrl_in: false,
            completion: crate::defer::EventSignal::new(),
        }
    }

    fn n_ports(&self) -> usize {
        self.ports.len()
    }

    /// Queue index for port `i`'s host->guest (in) or guest->host (out) queue.
    /// Port 0 uses 0/1; control uses 2/3; port i >= 1 uses 2+2i / 3+2i (Linux/qemu layout).
    fn in_q(&self, i: usize) -> usize {
        if i == 0 { 0 } else { 2 + 2 * i }
    }
    fn out_q(&self, i: usize) -> usize {
        if i == 0 { 1 } else { 3 + 2 * i }
    }
    const CTRL_IN: usize = 2;
    const CTRL_OUT: usize = 3;

    fn enqueue_ctrl(&mut self, pkt: Vec<u8>) {
        self.ctrl_out.push_back(pkt);
    }

    /// Send pending control messages through guest-posted control-in buffers.
    fn pump_ctrl<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.ctrl_out.is_empty() {
            return false;
        }
        // Only drain control packets once the guest has actually made the control-in queue
        // ready (QueueReady set). Before that the ring has no buffers and drain_limited would
        // still invoke the closure (consuming pairs from `outq`) without writing anything, so
        // PORT_ADD/PORT_READY/name packets were lost and Linux never created /dev/vport*.
        if !self.queues[Self::CTRL_IN].ready || self.queues[Self::CTRL_IN].num == 0 {
            return false;
        }
        let mut ring = std::mem::take(&mut self.queues[Self::CTRL_IN]);
        let mut any = false;
        let mut outq = std::mem::take(&mut self.ctrl_out);
        let _ = ring.drain_limited(mem, outq.len(), |_head, chain| {
            let Some(pkt) = outq.front() else {
                return None;
            };
            let pkt = pkt.clone();
            let mut written = 0u32;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    continue;
                }
                let take = (d.len as usize).min(pkt.len().saturating_sub(written as usize));
                if take == 0 {
                    break;
                }
                if mem
                    .write_bytes(d.addr, &pkt[written as usize..written as usize + take])
                    .is_err()
                {
                    break;
                }
                written += take as u32;
            }
            outq.pop_front();
            any = true;
            Some(written)
        });
        self.ctrl_out = outq;
        self.queues[Self::CTRL_IN] = ring;
        any
    }

    /// Deliver pending host->guest bytes for port `i` into its in_vq buffers.
    fn pump_in<M: GuestMem>(&mut self, i: usize, mem: &M) -> bool {
        if self.ports.get(i).map(|p| p.rx_pending.is_empty()).unwrap_or(true) {
            return false;
        }
        let qidx = self.in_q(i);
        let mut ring = std::mem::take(&mut self.queues[qidx]);
        let mut delivered = false;
        // Borrow port rx_pending outside the closure via a local take.
        let mut pending = std::mem::take(&mut self.ports[i].rx_pending);
        let _ = ring.drain_limited(mem, pending.len().max(1), |_head, chain| {
            let mut written = 0u32;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    continue;
                }
                let take = (d.len as usize).min(pending.len());
                if take == 0 {
                    break;
                }
                let bytes: Vec<u8> = pending.drain(..take).collect();
                if mem.write_bytes(d.addr, &bytes).is_err() {
                    // put back on failure
                    for b in bytes.into_iter().rev() {
                        pending.push_front(b);
                    }
                    break;
                }
                written += take as u32;
            }
            if written == 0 {
                return None;
            }
            delivered = true;
            Some(written)
        });
        self.ports[i].rx_pending = pending;
        self.queues[qidx] = ring;
        delivered
    }

    /// Handle guest->host data for port `i`.
    fn process_out<M: GuestMem>(&mut self, i: usize, mem: &M) -> bool {
        let qidx = self.out_q(i);
        let mut ring = std::mem::take(&mut self.queues[qidx]);
        let mut any = false;
        let backend = &mut self.ports[i].backend;
        let _ = ring.drain(mem, |_head, chain| {
            let mut total = 0u32;
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                let mut buf = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut buf).is_ok() {
                    backend.write(&buf);
                    total += d.len;
                }
            }
            any = true;
            Some(total)
        });
        self.queues[qidx] = ring;
        any
    }

    /// Handle guest->host control messages on c_ovq.
    fn process_ctrl<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[Self::CTRL_OUT]);
        let mut any = false;
        let mut msgs: Vec<Vec<u8>> = Vec::new();
        let _ = ring.drain(mem, |_head, chain| {
            let mut buf = Vec::new();
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                let mut b = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut b).is_ok() {
                    buf.extend_from_slice(&b);
                }
            }
            if buf.len() >= 8 {
                msgs.push(buf);
            }
            any = true;
            Some(0)
        });
        self.queues[Self::CTRL_OUT] = ring;
        for m in msgs {
            let id = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
            let event = u16::from_le_bytes([m[4], m[5]]);
            let value = u16::from_le_bytes([m[6], m[7]]);
            match event {
                DEVICE_READY if value != 0 && !self.device_ready => {
                    self.device_ready = true;
                    for pid in 0..self.n_ports() as u32 {
                        self.enqueue_ctrl(ctrl_packet(pid, PORT_ADD, 1));
                    }
                }
                PORT_READY if value != 0 => {
                    let idx = id as usize;
                    if idx < self.n_ports() {
                        self.ports[idx].port_ready = true;
                        if self.ports[idx].is_console {
                            self.enqueue_ctrl(ctrl_packet(id, CONSOLE_PORT, 1));
                            // RESIZE: cols/rows follow the control packet.
                            let mut r = ctrl_packet(id, RESIZE, 1);
                            r.extend_from_slice(&self.cols.to_le_bytes());
                            r.extend_from_slice(&self.rows.to_le_bytes());
                            self.enqueue_ctrl(r);
                        }
                        let mut name = ctrl_packet(id, PORT_NAME, 1);
                        name.extend_from_slice(self.ports[idx].name.as_bytes());
                        self.enqueue_ctrl(name);
                        self.enqueue_ctrl(ctrl_packet(id, PORT_OPEN, 1));
                    }
                }
                PORT_OPEN => {
                    let idx = id as usize;
                    if idx < self.n_ports() {
                        self.ports[idx].guest_open = value != 0;
                    }
                }
                _ => {}
            }
        }
        any
    }
}

impl VirtioDevice for VirtioSerialCore {
    fn device_id(&self) -> u32 {
        3
    }

    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            return 1;
        }
        let has_console = self.ports.first().map(|p| p.is_console).unwrap_or(false);
        let mut f = 1u32 << VIRTIO_CONSOLE_F_MULTIPORT;
        if has_console {
            f |= 1u32 << VIRTIO_CONSOLE_F_SIZE;
        }
        f
    }

    fn config_bytes(&self, out: &mut Vec<u8>) {
        // struct virtio_console_config { cols u16, rows u16, max_nr_ports u32, emerg_wr u32 }
        out.extend_from_slice(&self.cols.to_le_bytes());
        out.extend_from_slice(&self.rows.to_le_bytes());
        out.extend_from_slice(&(self.n_ports() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    fn queues(&self) -> &[Ring] {
        &self.queues
    }

    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }

    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        let mut any = false;
        match qidx {
            Self::CTRL_OUT => {
                any |= self.process_ctrl(mem);
                let pumped = self.pump_ctrl(mem);
                if pumped {
                    // Control packets (PORT_ADD / PORT_NAME ...) were written into the
                    // control-in queue (queue 2); interrupt THAT queue so the guest's
                    // control work runs and adds the ports. Returning true here only
                    // raises the interrupt for the queue the guest just notified (3).
                    self.raise_ctrl_in = true;
                }
                any |= pumped;
            }
            Self::CTRL_IN => {
                any |= self.pump_ctrl(mem);
            }
            0 | 1 => {
                // Port 0 data queues: queue 0 = in (host->guest), queue 1 = out (guest->host).
                if qidx == 1 {
                    any |= self.process_out(0, mem);
                }
                any |= self.pump_in(0, mem);
            }
            q => {
                // For i >= 1: in = 2+2i, out = 3+2i.
                if q >= 2 {
                    let i = (q - 2) / 2;
                    if i < self.n_ports() {
                        if q % 2 == 1 {
                            any |= self.process_out(i, mem);
                        }
                        any |= self.pump_in(i, mem);
                    }
                }
            }
        }
        any
    }

    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-serial")
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        Some(self.completion.clone())
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.ctrl_out.clear();
        self.device_ready = false;
        for p in self.ports.iter_mut() {
            p.port_ready = false;
            p.guest_open = false;
            p.rx_pending.clear();
        }
    }

    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll_queue(&self) -> Option<usize> {
        if self.raise_ctrl_in {
            Some(Self::CTRL_IN)
        } else {
            None
        }
    }
    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut any = false;
        for i in 0..self.n_ports() {
            // Pull host->guest bytes from unix backends.
            let mut tmp = Vec::new();
            let n = self.ports[i].backend.read_into(&mut tmp, 4096);
            for b in tmp {
                self.ports[i].rx_pending.push_back(b);
            }
            let _ = n;
            any |= self.pump_in(i, mem);
        }
        let pumped = self.pump_ctrl(mem);
        if pumped { self.raise_ctrl_in = true; }
        any |= pumped;
        any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio_dev::MmioVirtio;
    use crate::virtio_core::VirtioMmio;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    fn sink() -> Arc<Mutex<std::fs::File>> {
        Arc::new(Mutex::new(
            std::fs::File::create(std::env::temp_dir().join(format!(
                "ehyp-vserial-test-{}.log",
                std::process::id()
            )))
            .unwrap(),
        ))
    }

    fn setup(q: &mut Ring, desc: u64, avail: u64, used: u64) {
        q.set_num(8);
        q.desc = desc;
        q.avail = avail;
        q.used = used;
        q.set_ready(true);
    }

    /// Post one descriptor chain with OUT (guest->host) or IN (host->guest) buffers.
    fn post(m: &GuestMemoryMmap, desc: u64, avail: u64, used: u64, buf: u64, len: u32, write: bool, data: Option<&[u8]>) {
        if let Some(d) = data {
            m.write_slice(d, GuestAddress(buf)).unwrap();
        }
        let mut de = [0u8; 16];
        de[0..8].copy_from_slice(&buf.to_le_bytes());
        de[8..12].copy_from_slice(&len.to_le_bytes());
        de[12..14].copy_from_slice(&(if write { 2u16 } else { 0u16 }).to_le_bytes());
        m.write_slice(&de, GuestAddress(desc)).unwrap();
        // append avail entry at index 0 (tests post one at a time)
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(avail + 2)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(avail + 4)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(used + 2)).unwrap();
    }

    #[test]
    fn golden_identity_features_config() {
        let d = VirtioSerialCore::new(
            vec![SerialPort {
                name: "console".into(),
                is_console: true,
                backend: SerialBackend::Console(sink()),
                rx_pending: VecDeque::new(),
                guest_open: false,
                port_ready: false,
            }],
            80,
            24,
        );
        assert_eq!(d.device_id(), 3);
        let f = d.features_word(0);
        assert_ne!(f & (1 << VIRTIO_CONSOLE_F_MULTIPORT), 0, "MULTIPORT");
        assert_ne!(f & (1 << VIRTIO_CONSOLE_F_SIZE), 0, "SIZE for console");
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 12);
        assert_eq!(u16::from_le_bytes([cfg[0], cfg[1]]), 80, "cols");
        assert_eq!(u16::from_le_bytes([cfg[2], cfg[3]]), 24, "rows");
        assert_eq!(u32::from_le_bytes([cfg[4], cfg[5], cfg[6], cfg[7]]), 1, "max_nr_ports");
        assert_eq!(d.queues().len(), 4, "(1+1)*2 queues for 1 port");
    }

    #[test]
    fn control_handshake_sends_port_add_and_name() {
        let m = mem();
        let mut d = VirtioSerialCore::new(
            vec![SerialPort {
                name: "console".into(),
                is_console: true,
                backend: SerialBackend::Console(sink()),
                rx_pending: VecDeque::new(),
                guest_open: false,
                port_ready: false,
            }],
            80,
            24,
        );
        // control in (q2) and control out (q3) rings
        setup(&mut d.queues[2], 0x1000, 0x2000, 0x3000);
        setup(&mut d.queues[3], 0x4000, 0x5000, 0x6000);
        // guest posts control-in buffer (writable 64 bytes @0x7000) at desc 0x1000
        post(&m, 0x1000, 0x2000, 0x3000, 0x7000, 64, true, None);
        // guest sends DEVICE_READY(1) on c_ovq
        let pkt = ctrl_packet(0xffff_ffff, DEVICE_READY, 1);
        post(&m, 0x4000, 0x5000, 0x6000, 0x8000, pkt.len() as u32, false, Some(&pkt));
        d.notify(3, &m);
        // pump_ctrl runs inside notify: one PORT_ADD written into 0x7000
        let mut b = [0u8; 8];
        m.read_slice(&mut b, GuestAddress(0x7000)).unwrap();
        assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), 0, "port 0");
        assert_eq!(u16::from_le_bytes([b[4], b[5]]), PORT_ADD);
        assert_eq!(u16::from_le_bytes([b[6], b[7]]), 1);
        // now PORT_READY(1) from guest -> CONSOLE_PORT + RESIZE + PORT_NAME + PORT_OPEN queued
        // re-post a new control-in buffer (used idx already 1)
        let mut d2 = d;
        d2.queues[2] = Ring::new();
        setup(&mut d2.queues[2], 0x1000, 0x2000, 0x3000);
        // fresh avail index 1 at slot 0 (same mem addresses; used ring idx reset)
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3004)).unwrap();
        // post 4 control-in buffers
        let mut descs = [0u8; 16];
        for (i, buf) in [0x7000u64, 0x7100, 0x7200, 0x7300].iter().enumerate() {
            descs[0..8].copy_from_slice(&buf.to_le_bytes());
            descs[8..12].copy_from_slice(&64u32.to_le_bytes());
            descs[12..14].copy_from_slice(&2u16.to_le_bytes());
            m.write_slice(&descs, GuestAddress(0x1000 + i as u64 * 16)).unwrap();
            m.write_slice(&(i as u16).to_le_bytes(), GuestAddress(0x2004 + i as u64 * 2)).unwrap();
        }
        m.write_slice(&4u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        let pkt = ctrl_packet(0, PORT_READY, 1);
        m.write_slice(&pkt, GuestAddress(0x8000)).unwrap();
        // re-post the control-out buffer: avail idx 2 with slot 1 -> desc 0x4000
        m.write_slice(&2u16.to_le_bytes(), GuestAddress(0x5002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x5006)).unwrap();
        d2.notify(3, &m);
        // inspect the four control-in buffers
        let mut events = Vec::new();
        for buf in [0x7000u64, 0x7100, 0x7200, 0x7300] {
            let mut b = [0u8; 8];
            m.read_slice(&mut b, GuestAddress(buf)).unwrap();
            events.push(u16::from_le_bytes([b[4], b[5]]));
        }
        assert_eq!(events, vec![CONSOLE_PORT, RESIZE, PORT_NAME, PORT_OPEN]);
        let mut name = vec![0u8; 7];
        m.read_slice(&mut name, GuestAddress(0x7208)).unwrap();
        assert_eq!(&name, b"console");
    }

    #[test]
    fn guest_output_reaches_console_sink_and_mmio_probe() {
        let m = mem();
        let path = std::env::temp_dir().join(format!("ehyp-vserial-out-{}.log", std::process::id()));
        let f = Arc::new(Mutex::new(std::fs::File::create(&path).unwrap()));
        let mut d = VirtioSerialCore::new(
            vec![SerialPort {
                name: "console".into(),
                is_console: true,
                backend: SerialBackend::Console(f),
                rx_pending: VecDeque::new(),
                guest_open: false,
                port_ready: false,
            }],
            80,
            24,
        );
        // port 0 out queue is q1
        setup(&mut d.queues[1], 0x1000, 0x2000, 0x3000);
        post(&m, 0x1000, 0x2000, 0x3000, 0x4000, 5, false, Some(b"hello"));
        assert!(d.notify(1, &m));
        let got = std::fs::read_to_string(&path).unwrap();
        assert_eq!(got, "hello");
        let _ = std::fs::remove_file(&path);
        // mmio probe
        let w = VirtioMmio::new(d, 30);
        let mut b = [0u8; 4];
        w.read(crate::virtio_mmio::DEVICE_ID, &mut b);
        assert_eq!(u32::from_le_bytes(b), 3);
    }
}
