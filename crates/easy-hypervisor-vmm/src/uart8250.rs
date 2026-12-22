//! A 16550A-compatible UART on COM1 (I/O ports 0x3F8..0x3FF), now backed by the rust-vmm
//! `vm-superio` crate's `Serial`.
//!
//! WHY THIS SHAPE: this module used to hand-model the full 16550A register set (IER/FCR/LCR/MCR/IIR/
//! LSR/MSR/SCR/DLL/DLM) so that a probing guest driver (Linux, FreeBSD's `ns8250`, ...) would see a
//! sane chip instead of a per-guest constant hack. `vm-superio` provides exactly that model — the
//! documented 16550A programming interface with the correct reset state, loopback semantics and (here
//! unused) interrupt triggering. We keep only the glue specific to easy-hypervisor:
//!   * the console sink is an `Arc<Mutex<File>>` shared with the `isa-debugcon` (0x402) path, so both
//!     the UART's THR writes and OVMF's debug port land in the same serial log;
//!   * input is fed from the `serial_rx` queue via `enqueue_raw_bytes` (the crate owns the RX FIFO and
//!     the RBR/LSR behaviour, so reading RBR pops correctly and LSR.DR reflects queued data).
//!
//! The only piece not delegated is conversion of the absolute COM1 port to a bank offset
//! (`port_offset`), which stays here because it is routing, not device state.

use std::io::Write;
use std::sync::{Arc, Mutex};

use vm_superio::serial::NoEvents;
use vm_superio::{Serial, Trigger};

/// The UART interrupt trigger: raises a shared "IRQ asserted" flag that the run loop uses to drive the
/// COM1 GSI4 line. qemu delivers IRQ4 for the serial port (MEASURED: ~21k IRQ4 assertions during a
/// boot) — the guest's serial driver uses TX-empty/RX interrupts, so without GSI4 the guest's console
/// write path stalls waiting for an IRQ that never comes.
#[derive(Clone)]
pub struct SerialTrigger {
    pub irq: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Trigger for SerialTrigger {
    type E = ();
    fn trigger(&self) -> Result<(), Self::E> {
        self.irq.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Shared console sink: the serial log file. Both COM1 THR writes and the debugcon (0x402) write to
/// it, so it is `Arc<Mutex<…>>` and cheap to clone for either path.
pub type SharedSink = Arc<Mutex<std::fs::File>>;

/// A `Write` adapter over a shared, mutex-guarded `File`. `vm-superio`'s `Serial` writes the guest's
/// THR bytes through this, so the log file is shared with the debugcon path without each holding a
/// distinct fd/offset.
///
/// LINE/BURST BUFFERED: `vm-superio`'s `Serial::write` does `write_all(&[byte]) + flush()` for EVERY
/// console byte, and a bare `File` makes each `write_all` a `write(2)` syscall — MEASURED at exactly
/// 1.00 syscalls/byte (18335 writes for 18305 serial bytes during a boot, ~50 ms of CPU in the hot
/// path). This adapter accumulates bytes and emits ONE `write()` per line (or per 4 KiB), which
/// collapses a boot's tens of thousands of syscalls to a few hundred. Correctness for newline-less
/// trailing output (e.g. a `login:` prompt the guest never follows with more bytes) is preserved by a
/// 50 ms background flusher that drains any residual buffer, so such output still appears promptly.
#[derive(Clone)]
pub struct MutexFile {
    sink: SharedSink,
    /// Pending bytes not yet written to `sink`. Shared with the background flusher thread.
    buf: Arc<Mutex<Vec<u8>>>,
    /// Signals the flusher that bytes are waiting (or the writer was dropped). Replaces the old
    /// 50 ms sleep-poll: the flusher waits on this condvar and drains immediately on notify.
    wake: Arc<(Mutex<bool>, std::sync::Condvar)>,
    /// Lifetime token: the flusher thread holds a `Weak` to it and exits when this is dropped (i.e.
    /// when the UART/VM is torn down), so `serve --multi`/restarts do not accumulate flusher threads.
    _alive: Arc<()>,
    /// True while the flusher has been woken and has not yet run (coalesces per-byte notifies).
    wake_notified: Arc<std::sync::atomic::AtomicBool>,
}

impl MutexFile {
    pub fn new(sink: SharedSink) -> Self {
        let buf = Arc::new(Mutex::new(Vec::<u8>::with_capacity(8192)));
        let alive = Arc::new(());
        let wake = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let wake_notified = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let sink_bg = sink.clone();
            let buf_bg = buf.clone();
            let weak = Arc::downgrade(&alive);
            let wake_bg = wake.clone();
            let wake_flag_bg = wake_notified.clone();
            // Best-effort: if the thread cannot be spawned the sink still works (drains on newline/4KiB).
            let _ = std::thread::Builder::new()
                .name("serial-flush".into())
                .spawn(move || {
                    let notified = wake_flag_bg;
                    while weak.upgrade().is_some() {
                        let (lock, cv) = &*wake_bg;
                        let mut pending = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if !*pending {
                            // Wait up to 50 ms so a dropped writer is noticed even if no notify lands.
                            let (g, _) = cv.wait_timeout(pending, std::time::Duration::from_millis(50))
                                .unwrap_or_else(|e| e.into_inner());
                            pending = g;
                        }
                        *pending = false;
                        // Keep `wake_notified` set across a flusher drain: it means "a conditional
                        // (newline-less) flush notification is already queued for this buffer epoch".
                        // Clearing it here made every byte of a newline-less stream (e.g. the serial
                        // benchmark's '.' flood) wake the flusher again for another 1-byte write(2).
                        // It is cleared only when the writer does a synchronous drain on a newline /
                        // 4 KiB trigger, so partial lines are batched by the 50 ms flusher timeout.
                        let _ = &notified;
                        drop(pending);
                        drain_serial(&buf_bg, &sink_bg);
                    }
                });
        }
        MutexFile { sink, buf, wake, _alive: alive, wake_notified }
    }
    /// Wake the flusher so a trailing (newline-less) line is written promptly.
    fn notify_flusher(&self) {
        let (lock, cv) = &*self.wake;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cv.notify_one();
    }
}

/// Move any pending bytes from `buf` into `sink` with a single `write()`. Never holds the buffer lock
/// while writing, so it cannot deadlock against a concurrent `MutexFile::write`.
fn drain_serial(buf: &Arc<Mutex<Vec<u8>>>, sink: &SharedSink) {
    let chunk = {
        let mut b = buf.lock().unwrap_or_else(|e| e.into_inner());
        if b.is_empty() {
            return;
        }
        std::mem::take(&mut *b)
    };
    if let Ok(mut f) = sink.lock() {
        let _ = f.write_all(&chunk);
    }
}

impl Write for MutexFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Cached: this runs on EVERY console byte; std::env::var_os would take the env lock each time.
        // EASY_HYPERVISOR_SERIAL_FLUSH=1 forces a drain after every write (old diagnostic behaviour:
        // 1 syscall/byte), useful for watching a guest that floods its console (e.g. macOS XNU) advance.
        let force = crate::envcfg::serial_flush();
        {
            let mut b = self
                .buf
                .lock()
                .map_err(|_| std::io::Error::other("serial log mutex poisoned"))?;
            b.extend_from_slice(buf);
            // Drain a completed line at once (boot output ends every line with '\n'); also cap the
            // buffer so a newline-less flood cannot grow it without bound.
            let trigger = force || buf.contains(&b'\n') || b.len() >= 4096;
            if !trigger {
                // Trailing partial line: hand it to the flusher (condvar notify, no sleep-poll).
                // Coalesce with the atomic notify flag ONLY: an earlier `was_empty ||` short-circuit
                // meant the flag was never set on the first byte of a partial line, so every byte of
                // a newline-less flood (e.g. the serial benchmark's '.' stream) took the `was_empty`
                // branch and woke the flusher for a 1-byte write(2) each time (MEASURED: the
                // `serial-flush` thread burned ~0.7 s of system time per 256 KiB, ~2x the byte rate
                // in syscalls). Now one notify is queued per pending burst; the drain happens in the
                // flusher or at the next newline/4 KiB trigger.
                drop(b);
                if !self.wake_notified.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    self.notify_flusher();
                }
                return Ok(buf.len());
            }
        }
        self.wake_notified.store(false, std::sync::atomic::Ordering::Release);
        drain_serial(&self.buf, &self.sink);
        Ok(buf.len())
    }

    /// `vm-superio` calls this after every byte. It is deliberately a no-op: the data is already in
    /// `buf` and will be emitted on the next newline / 4 KiB / 50 ms flusher tick. (A real `flush()`
    /// here would reintroduce the per-byte syscall this type exists to eliminate.)
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The COM1-ish UART: a `vm-superio` `Serial` writing into a shared `File` sink.
pub struct Uart8250 {
    inner: Serial<SerialTrigger, NoEvents, MutexFile>,
    /// Shared COM1 IRQ-asserted flag, driven by the crate's Trigger and read by the run loop.
    pub irq: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Clonable writer (shared sink/buffer) so `restore_state` can rebuild the crate's `Serial` with
    /// `from_state` while keeping the same output log.
    writer: MutexFile,
}

impl Uart8250 {
    /// Build the UART around the shared serial-log sink.
    pub fn new(sink: SharedSink) -> Self {
        Self::with_sink(MutexFile::new(sink))
    }

    /// Build a 16550A around a (possibly shared) line-buffered sink. COM2 passes a clone of COM1's
    /// `MutexFile`: one flusher thread and one log file, but two **independent register files**
    /// (separate SCR/LCR/IER/MCR/FIFOs). Aliasing COM2 onto COM1's register file made the scratch
    /// probe succeed, then illumos attached the phantom second port (`asy1`) and wedged boot, while
    /// ReactOS's HAL requires the COM2 scratch probe to succeed. Separate devices satisfy both.
    pub fn with_sink(sink: MutexFile) -> Self {
        let irq = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let trig = SerialTrigger { irq: irq.clone() };
        let writer = sink.clone();
        Uart8250 {
            inner: Serial::new(trig, sink),
            irq,
            writer,
        }
    }

    /// Read a byte from bank `offset`. Returns the register value; reading RBR (offset 0, not DLAB)
    /// pops the next queued RX byte from the crate's internal FIFO, and LSR reflects whether data is
    /// available — the same contract the caller relied on before.
    pub fn read(&mut self, offset: u8) -> u8 {
        self.inner.read(offset)
    }

    /// Write a byte to bank `offset`. A THR write (offset 0, not DLAB) is forwarded by the crate to the
    /// injected sink as console output; every other register is latched inside the crate's model.
    pub fn write(&mut self, offset: u8, value: u8) {
        // The crate returns a Trigger/IO error; with NoTrigger and a File sink the only failure is an
        // I/O error on the log write, which we deliberately ignore (a full/closed log must not wedge
        // the guest's console).
        let _ = self.inner.write(offset, value);
    }

    /// Feed received bytes (typed into COM1) into the crate's RX FIFO, honoring loopback and FIFO
    /// capacity. Returns how many bytes were accepted.
    pub fn enqueue_input(&mut self, bytes: &[u8]) -> usize {
        self.inner.enqueue_raw_bytes(bytes).unwrap_or(0)
    }
    /// Snapshot the 16550A register state (vm-superio `SerialState`) + pending IRQ flag.
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let st = self.inner.state();
        let mut w = crate::snapshot::W::new();
        w.u8(st.baud_divisor_low);
        w.u8(st.baud_divisor_high);
        w.u8(st.interrupt_enable);
        w.u8(st.interrupt_identification);
        w.u8(st.line_control);
        w.u8(st.line_status);
        w.u8(st.modem_control);
        w.u8(st.modem_status);
        w.u8(st.scratch);
        w.bytes(&st.in_buffer);
        w.bool(self.irq.load(std::sync::atomic::Ordering::SeqCst));
        w.finished()
    }
    pub(crate) fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(a), Some(bb), Some(c), Some(d), Some(e), Some(f), Some(g), Some(h), Some(i)) =
            (r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8()) else { return false; };
        let Some(inbuf) = r.bytes() else { return false; };
        let Some(irq) = r.bool() else { return false; };
        let st = vm_superio::SerialState {
            baud_divisor_low: a, baud_divisor_high: bb, interrupt_enable: c,
            interrupt_identification: d, line_control: e, line_status: f,
            modem_control: g, modem_status: h, scratch: i, in_buffer: inbuf.to_vec(),
        };
        let trig = SerialTrigger { irq: self.irq.clone() };
        let old_irq = self.irq.load(std::sync::atomic::Ordering::SeqCst);
        match Serial::from_state(&st, trig, NoEvents, self.writer.clone()) {
            Ok(ser) => {
                self.inner = ser;
                // `from_state` triggers the IRQ when THR/RDA interrupts are pending; otherwise keep
                // the snapshot's flag.
                if old_irq && !self.irq.load(std::sync::atomic::Ordering::SeqCst) {
                    // keep whatever the crate computed; nothing to restore beyond irq flag
                }
                self.irq.store(irq, std::sync::atomic::Ordering::SeqCst);
                true
            }
            Err(_) => false,
        }
    }
}

/// Convert an absolute I/O port in the COM1/COM2 range into a bank offset, or None if outside it.
///
/// COM2 (0x2F8..=0x2FF) is included because a guest probes EVERY legacy serial port it knows
/// about, and the probe is destructive when the port is absent:
///
/// ```text
/// Uart16550DoesPortExist(base):        ; ntoskrnl, release image at 0x80583690
///     out base+7, 0..255               ; SCRATCH register
///     in  al, base+7                   ; must read back the same byte
/// ```
///
/// MEASURED on ReactOS (release ISO): the port it probes is COM2, not COM1 - the sampled
/// registers at the probe are `rax=0x2f8 rbx=0x2f8 rdx=0x2ff rcx=0x2fc`. With only COM1 modelled
/// every COM2 read returned 0xFF, so all 256 iterations mismatched, the probe reported "no port",
/// and the guest then looped forever in it (98% CPU, RIP alternating between 0x80583699/0x8058369a
/// for the life of the run). qemu here exposes more than one 16550, which is why the same probe
/// succeeds there and the guest boots. Aliasing COM2 onto the same register file is the same
/// trade the board makes for an absent second port: the probe gets a consistent chip and moves on.
pub fn port_offset(port: u16) -> Option<u8> {
    if (0x3F8..=0x3FF).contains(&port) {
        Some((port - 0x3F8) as u8)
    } else if (0x2F8..=0x2FF).contains(&port) {
        Some((port - 0x2F8) as u8)
    } else {
        None
    }
}

/// A sink that discards output, used when no serial log is configured. Implemented as a write to a
/// throwaway file is unnecessary; we instead wrap `std::io::sink()` — but `Serial` wants a specific
/// `Arc<Mutex<File>>` type, so callers without a log use `std::fs::File::open("/dev/null")`.
pub fn null_sink() -> SharedSink {
    // /dev/null always exists on the Unix hosts we target (Linux KVM). If it somehow fails to open,
    // fall back to a temp file so the UART still has a Write target.
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .or_else(|_| {
            let p = std::env::temp_dir().join(format!("easy-hypervisor-null-{}.log", std::process::id()));
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
        })
        .expect("a writable sink for the UART");
    Arc::new(Mutex::new(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink() -> SharedSink {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = format!(
            "/tmp/ehyp_uart_test_{}_{}.log",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(p).unwrap();
        Arc::new(Mutex::new(f))
    }

    #[test]
    fn iir_says_no_interrupt_pending() {
        // IIR bits 3:1 encode the pending-interrupt cause; all zero means "no interrupt pending".
        // The bug that broke FreeBSD: the old constant 0xFF has bits 3:1 = 0b111 (a bogus cause),
        // which a driver's probe mis-handled. vm-superio's IIR must have cause == 0.
        let mut u = Uart8250::new(sink());
        let v = u.read(2); // IIR
        assert_eq!((v >> 1) & 0x7, 0, "IIR cause bits must be 0, got {v:#x}");
        assert_eq!(v & 0x01, 0x01, "IIR bit0 = 1 when no interrupt pending");
    }

    #[test]
    fn lsr_reports_thr_empty_at_reset() {
        let mut u = Uart8250::new(sink());
        let lsr = u.read(5); // LSR
        assert_ne!(lsr & 0x20, 0, "THRE set (transmitter empty)");
        assert_ne!(lsr & 0x40, 0, "TEMT set");
    }

    #[test]
    fn thr_write_reaches_sink_and_lsr_clears_dr() {
        let s = sink();
        let mut u = Uart8250::new(s.clone());
        // The sink is now line-buffered (one write() per line instead of one per byte). Boot output
        // is '\n'-terminated, so a full line is what a driver actually emits; the newline triggers a
        // drain, and the bytes must then be present in the sink.
        u.write(0, b'A'); // THR
        u.write(0, b'\n'); // drains the line into the sink
                            // LSR.DR should be clear after no input queued.
        let lsr = u.read(5);
        assert_eq!(lsr & 0x01, 0, "no data ready when RX FIFO empty");
        let s = s.lock().unwrap();
        let n = s.metadata().unwrap().len();
        assert!(n >= 1, "at least one byte written to the sink after a newline");
    }

    #[test]
    fn newline_less_output_drains_via_background_flusher() {
        // A guest that writes without a trailing newline (e.g. a bare 'login:' prompt) must still
        // reach the sink promptly; the 50 ms background flusher guarantees it.
        let s = sink();
        let mut u = Uart8250::new(s.clone());
        u.write(0, b'X'); // THR, no newline
        let mut seen = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            if s.lock().unwrap().metadata().unwrap().len() >= 1 {
                seen = true;
                break;
            }
        }
        assert!(seen, "a newline-less byte drains within ~400ms via the background flusher");
    }

    #[test]
    fn port_offset_maps_com1_and_com2_ranges() {
        assert_eq!(port_offset(0x3F8), Some(0));
        assert_eq!(port_offset(0x3FD), Some(5));
        assert_eq!(port_offset(0x3FF), Some(7));
        // COM2 aliases the same register file: a guest probes every legacy serial port it knows,
        // and Uart16550DoesPortExist writes 0..255 to base+7 and requires each to read back. An
        // unmodelled COM2 answers 0xFF every time, so the probe never succeeds - MEASURED as
        // ReactOS spinning forever at 0x8058369a with rdx=0x2ff.
        assert_eq!(port_offset(0x2F8), Some(0));
        assert_eq!(port_offset(0x2FF), Some(7));
        assert_eq!(port_offset(0x400), None);
        assert_eq!(port_offset(0x2F0), None);
    }

    /// The exact probe ReactOS runs (release ntoskrnl 0x80583690..0x805836b4): write 0..=255 to
    /// SCRATCH (base+7) and compare each read-back. Both com ports must round-trip all 256 values,
    /// otherwise the guest concludes the port is absent and spins.
    #[test]
    fn scratch_probe_succeeds_on_both_com_ports() {
        for base in [0x3F8u16, 0x2F8u16] {
            let mut u = Uart8250::new(sink());
            let off = port_offset(base + 7).expect("scratch register must be routed");
            for v in 0u16..256 {
                let b = v as u8;
                u.write(off, b);
                assert_eq!(u.read(off), b, "port {:#x} scratch {:#04x}", base, b);
            }
        }
    }

    #[test]
    fn com1_and_com2_have_independent_register_files() {
        let s = sink();
        let mut a = Uart8250::new(s.clone());
        let mut b = Uart8250::with_sink(MutexFile::new(s));
        a.write(7, 0x5a);
        b.write(7, 0xa5);
        assert_eq!(a.read(7), 0x5a, "COM1 scratch keeps its own value");
        assert_eq!(b.read(7), 0xa5, "COM2 scratch is a separate chip, not an alias of COM1");
    }

    #[test]
    fn enqueued_input_is_readable_back() {
        let mut u = Uart8250::new(sink());
        let n = u.enqueue_input(b"hi");
        assert_eq!(n, 2, "two bytes accepted");
        let lsr = u.read(5);
        assert_ne!(lsr & 0x01, 0, "LSR.DR set when RX has data");
        assert_eq!(u.read(0), b'h');
        assert_eq!(u.read(0), b'i');
    }

    #[test]
    fn divisor_latch_round_trips() {
        // With LCR.DLAB set, offsets 0/1 are DLL/DLM. A driver programs the baud divisor then clears
        // DLAB; reading the latches back must return what was written (a real 16550A contract).
        let mut u = Uart8250::new(sink());
        u.write(3, 0x80); // LCR: DLAB=1
        u.write(0, 0x01); // DLL
        u.write(1, 0x00); // DLM
        assert_eq!(u.read(0), 0x01, "DLL readback");
        assert_eq!(u.read(1), 0x00, "DLM readback");
        u.write(3, 0x03); // LCR: 8N1, DLAB=0
        assert_eq!(u.read(3) & 0x80, 0, "DLAB cleared in LCR readback");
    }

    #[test]
    fn scratch_register_round_trips() {
        // SCR (offset 7) is a plain read/write scratch byte on the 16550A.
        let mut u = Uart8250::new(sink());
        u.write(7, 0xA5);
        assert_eq!(u.read(7), 0xA5, "scratch readback");
    }
}
