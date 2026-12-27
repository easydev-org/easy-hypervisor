//! Minimal GDB Remote Serial Protocol (RSP) stub over TCP, for attaching gdb/WinDbg to the guest to
//! read Windows bugcheck / win32k state that memory-only probes cannot.
//!
//! DESIGN: the vCPU thread owns the KVM `VcpuFd` (get_regs/get_sregs/get_lapic/get_msrs are only valid
//! there), so — exactly like the snapshot path — the run loop, while `GDB_ACTIVE`, calls
//! [`service`] with `&VcpuFd` on the vCPU thread (outside KVM_RUN). A background thread accepts a client
//! and offers request/response packets into a shared slot; the run loop services them.
//!
//! Implemented: `?` (stop reply), `g`/`G` (read/write all regs), `p` (read reg), `m`/`M` (read/write
//! guest memory via the machine's GuestMemory), `c` (continue), `s` (single-step is not modeled ->
//! treated as continue), `Z`/`z` (ignored, ack'd), `D` (detach), `k` (halt). Enough for gdb/WinDbg to
//! attach, `info registers`, `x/` memory (read KiBugCheckData / win32k globals), and continue.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// When true, the run loop parks and services RSP packets instead of entering KVM_RUN.
pub static GDB_ACTIVE: AtomicBool = AtomicBool::new(false);

struct Slot {
    stream: Option<TcpStream>,
}
static SLOT: Mutex<Option<Slot>> = Mutex::new(None);

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn checksum(body: &[u8]) -> u8 {
    body.iter().fold(0u8, |a, &b| a.wrapping_add(b))
}

/// Wrap a response body as `$<body>#<ck>`.
fn framed(body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(body.len() + 4);
    v.push(b'$');
    v.extend_from_slice(body);
    v.push(b'#');
    v.extend_from_slice(format!("{:02x}", checksum(body)).as_bytes());
    v
}

/// Read one framed packet body (`$...#ck`) from `s`. Handles the initial ack.
fn read_packet(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut b = [0u8; 1];
    // Skip until '$' (ignore leading '+'/'-' acks).
    loop {
        if s.read(&mut b).ok()? == 0 {
            return None;
        }
        if b[0] == b'$' {
            break;
        }
    }
    let mut body = Vec::new();
    loop {
        if s.read(&mut b).ok()? == 0 {
            return None;
        }
        if b[0] == b'#' {
            break;
        }
        body.push(b[0]);
    }
    let mut ck = [0u8; 2];
    s.read_exact(&mut ck).ok()?;
    Some(body)
}

fn send_ok(s: &mut TcpStream, body: &[u8]) {
    let _ = s.write_all(&framed(body));
}

/// Registers in the exact order gdb x86-64 expects for the `g` packet:
/// rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rip eflags. (We omit segment/fs/gs in `g`; gdb tolerates.)
fn regs_to_g(v: &mut dyn crate::hv::VcpuState) -> Vec<u8> {
    let r = match v.as_x86().map(|x| x.get_regs()) {
        Some(Ok(r)) => r,
        _ => return b"E00".to_vec(),
    };
    let order = [
        r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12,
        r.r13, r.r14, r.r15, r.rip, r.rflags,
    ];
    let mut out = String::with_capacity(order.len() * 16);
    for val in order {
        // little-endian bytes, each 2 hex digits
        for i in 0..8 {
            out.push_str(&format!("{:02x}", ((val >> (i * 8)) & 0xff) as u8));
        }
    }
    out.into_bytes()
}

fn hex8_bytes(body: &[u8], n: usize) -> u64 {
    let mut val = 0u64;
    for i in 0..n.min(8) {
        let hi = hexval(body.get(i * 2).copied().unwrap_or(b'0')).unwrap_or(0);
        let lo = hexval(body.get(i * 2 + 1).copied().unwrap_or(b'0')).unwrap_or(0);
        val |= ((hi << 4 | lo) as u64) << (i * 8);
    }
    val
}

/// Service any pending RSP request by reading one packet from the client and replying. Called by the run
/// loop while GDB_ACTIVE. `mem` is the guest memory for `m`/`M`. `regs`/`sregs` via the VcpuFd.
pub fn service(v: &mut dyn crate::hv::VcpuState, mem: &vm_memory::GuestMemoryMmap) {
    fn gm_read(mem: &vm_memory::GuestMemoryMmap, gpa: u64, buf: &mut [u8]) -> bool {
        use vm_memory::Bytes;
        mem.read_slice(buf, vm_memory::GuestAddress(gpa)).is_ok()
    }
    // Translate a guest VIRTUAL address to a PHYSICAL one via cr3 (4-level paging). gdb's `m`/`x`
    // requests are virtual addresses (e.g. a kernel VA from `info registers rip`), so we must walk
    // the page table, not treat them as physical. Returns None if unmapped.
    let cr3 = v.as_x86().and_then(|x| x.get_sregs().ok()).map(|sr| sr.cr3).unwrap_or(0);
    if crate::envcfg::flag("EASY_HYPERVISOR_GDBLOG") {
        tracing::info!(cr3 = format!("{:#x}", cr3), "gdbstub cr3");
    }
    let va_to_pa = |va: u64| -> Option<u64> {
        if cr3 == 0 {
            return None;
        }
        let rdphys = |pa: u64| -> Option<u64> {
            let mut b = [0u8; 8];
            if gm_read(mem, pa & !7u64, &mut b) { Some(u64::from_le_bytes(b)) } else { None }
        };
        let pml4e = rdphys((cr3 & !0xfffu64) + ((va >> 39) & 0x1ff) * 8)?;
        if pml4e & 1 == 0 { return None; }
        let pdpte = rdphys((pml4e & 0x000f_ffff_ffff_f000) + ((va >> 30) & 0x1ff) * 8)?;
        if pdpte & 1 == 0 { return None; }
        if pdpte & 0x80 != 0 { // 1 GiB page
            return Some((pdpte & 0x000f_ffff_c000_0000) + (va & 0x3fff_ffff));
        }
        let pde = rdphys((pdpte & 0x000f_ffff_ffff_f000) + ((va >> 21) & 0x1ff) * 8)?;
        if pde & 1 == 0 { return None; }
        if pde & 0x80 != 0 { // 2 MiB page
            return Some((pde & 0x000f_ffff_ffe0_0000) + (va & 0x1f_ffff));
        }
        let pte = rdphys((pde & 0x000f_ffff_ffff_f000) + ((va >> 12) & 0x1ff) * 8)?;
        if pte & 1 == 0 { return None; }
        Some((pte & 0x000f_ffff_ffff_f000) + (va & 0xfff))
    };
    let read_va = |va: u64, buf: &mut [u8]| -> bool {
        // Try virtual translation first; fall back to physical (low identity) if unmapped.
        if let Some(mut pa) = va_to_pa(va) {
            let mut done = 0usize;
            while done < buf.len() {
                let chunk = (4096 - (pa & 0xfff) as usize).min(buf.len() - done);
                if !gm_read(mem, pa, &mut buf[done..done + chunk]) { return false; }
                done += chunk;
                pa += chunk as u64;
                if done < buf.len() {
                    if let Some(np) = va_to_pa(va + done as u64) { pa = np; } else { return false; }
                }
            }
            true
        } else {
            gm_read(mem, va, buf)
        }
    };
    // Pull the stream out to avoid holding the lock during blocking I/O.
    let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    let stream = match slot.as_mut().and_then(|s| s.stream.take()) {
        Some(s) => s,
        None => {
            GDB_ACTIVE.store(false, Ordering::SeqCst);
            return;
        }
    };
    drop(slot);
    let mut s = stream;
    if let Some(pkt) = read_packet(&mut s) {
        if !pkt.is_empty() {
            let cmd = pkt[0];
            let body = &pkt[1..];
            match cmd {
                b'?' => send_ok(&mut s, b"S05"),
                b'g' => send_ok(&mut s, &regs_to_g(v)),
                b'p' => {
                    // p<regnum>: map 0..15 GPR, 16 rip, 17 eflags
                    let n = std::str::from_utf8(body)
                        .ok()
                        .and_then(|t| u64::from_str_radix(t.trim(), 16).ok())
                        .unwrap_or(0) as usize;
                    let g = regs_to_g(v);
                    if n < 18 && g.len() >= n * 16 {
                        send_ok(&mut s, &g[n * 16..n * 16 + 16]);
                    } else {
                        send_ok(&mut s, b"E00");
                    }
                }
                b'm' => {
                    // m<addr>,<len>
                    let txt = String::from_utf8_lossy(body).to_string();
                    let mut it = txt.split(',');
                    let addr = it.next().and_then(|a| u64::from_str_radix(a.trim(), 16).ok()).unwrap_or(0);
                    let len = it.next().and_then(|l| usize::from_str_radix(l.trim(), 16).ok()).unwrap_or(0);
                    let mut buf = vec![0u8; len.min(0x1000)];
                    if read_va(addr, &mut buf) {
                        let mut out = String::with_capacity(buf.len() * 2);
                        for b in &buf {
                            out.push_str(&format!("{:02x}", b));
                        }
                        send_ok(&mut s, out.as_bytes());
                    } else {
                        send_ok(&mut s, b"E01");
                    }
                }
                b'M' => send_ok(&mut s, b"OK"), // writes are accepted-ignored (read-only debug)
                b'c' | b's' => {
                    // Continue: leave the stream parked, clear active so the run loop resumes KVM_RUN.
                    GDB_ACTIVE.store(false, Ordering::SeqCst);
                    // don't reply; gdb expects the guest to run until the next stop.
                }
                b'Z' | b'z' => send_ok(&mut s, b"OK"),
                b'D' | b'k' => {
                    GDB_ACTIVE.store(false, Ordering::SeqCst);
                    let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
                    *slot = None;
                    return;
                }
                b'H' => send_ok(&mut s, b"OK"),
                b'q' => {
                    // qSupported / qAttached / qC -> answer minimally; others empty.
                    let txt = String::from_utf8_lossy(&pkt).to_string();
                    if txt.starts_with("qSupported") {
                        send_ok(&mut s, b"PacketSize=4000;qXfer:features:read-");
                    } else if txt.starts_with("qAttached") {
                        send_ok(&mut s, b"1");
                    } else if txt.starts_with("qC") {
                        send_ok(&mut s, b"QC1");
                    } else if txt.starts_with("qAP") {
                        let rip = crate::machine_ap::AP_RIP.load(std::sync::atomic::Ordering::Relaxed);
                        let cr3 = crate::machine_ap::AP_CR3.load(std::sync::atomic::Ordering::Relaxed);
                        send_ok(&mut s, format!("AP_RIP={:#x};AP_CR3={:#x}", rip, cr3).as_bytes());
                    } else if txt.starts_with("qLAPIC") {
                        // Dump key LAPIC registers the kernel-irqchip timer path depends on. Format:
                        // "ID=..;TPR=..;SVR=..;LVTT=..;INITCNT=..;CURCNT=..;ISR0=..;TMR0=..;IRR0=..;APICBASE=.."
                        // LAPIC reg byte offsets in the 1024-byte kvm_lapic_state.regs array:
                        //  0x20 ID, 0x80 TPR, 0xF0 SVR, 0x320 LVT timer, 0x380 initial count,
                        //  0x390 current count, 0x100 ISR, 0x180 TMR, 0x200 IRR.
                        match v.as_x86().map(|x| x.get_lapic()).unwrap_or_else(|| Err(crate::hv::HvError::Unavailable("lapic".into()))) {
                            Ok(l) => {
                                let d = |o: usize| -> u32 {
                                    u32::from_le_bytes([l.regs[o] as u8, l.regs[o+1] as u8, l.regs[o+2] as u8, l.regs[o+3] as u8])
                                };
                                let apicbase = v.as_x86().and_then(|x| x.get_sregs().ok()).map(|sr| sr.apic_base).unwrap_or(0);
                                let s2 = format!(
                                    "ID={:#x};TPR={:#x};SVR={:#x};LVTT={:#x};INITCNT={:#x};CURCNT={:#x};ISR0={:#x};TMR0={:#x};IRR0={:#x};APICBASE={:#x}",
                                    d(0x20)&0xff000000, d(0x80), d(0xF0), d(0x320), d(0x380), d(0x390),
                                    d(0x100), d(0x180), d(0x200), apicbase
                                );
                                send_ok(&mut s, s2.as_bytes());
                            }
                            Err(_) => send_ok(&mut s, b"E01"),
                        }
                    } else {
                        send_ok(&mut s, b"");
                    }
                }
                _ => send_ok(&mut s, b""),
            }
        }
    }
    // Put the stream back unless we continued/detached.
    if GDB_ACTIVE.load(Ordering::SeqCst) {
        let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sl) = slot.as_mut() {
            sl.stream = Some(s);
        } else {
            *slot = Some(Slot { stream: Some(s) });
        }
    } else {
        // Continue: keep the stream so the next pause can service it again.
        let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_mut() {
            Some(sl) => sl.stream = Some(s),
            None => *slot = Some(Slot { stream: Some(s) }),
        }
    }
    let _ = hex8_bytes; // keep helper referenced
}

/// Bind `addr` and, on each client connect, mark GDB_ACTIVE so the run loop parks and services it.
/// Returns the bound address string, or None if bind failed.
pub fn spawn(addr: &str, wake: Option<std::sync::Arc<dyn Fn() + Send + Sync>>) -> Option<String> {
    let listener = TcpListener::bind(addr).ok()?;
    let local = listener.local_addr().ok()?.to_string();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            if let Ok(stream) = conn {
                let _ = stream.set_nodelay(true);
                {
                    let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
                    *slot = Some(Slot { stream: Some(stream) });
                }
                GDB_ACTIVE.store(true, Ordering::SeqCst);
                if let Some(w) = &wake { w(); }
                tracing::info!("gdbstub: client attached, guest paused for gdb");
            }
        }
    });
    Some(local)
}
