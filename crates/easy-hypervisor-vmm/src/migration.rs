//! Live migration (pre-copy dirty-page logging + stop-and-copy) for a running VM.
//!
//! SOURCE (`send`): guest RAM slots are registered with `MEM_LOG_DIRTY_PAGES`; while the guest
//! keeps running we periodically read+clear the KVM dirty page bitmap (`Vm::get_dirty_log`) and
//! stream only the dirty 4 KiB pages to the destination. When the dirty set drops below a
//! threshold (or a round cap is hit) we pause the VM, stream the final dirty pages, save the
//! meta-only snapshot (vCPU + irqchip/PIT/clock + device state, no RAM) and wait for the
//! destination's ack. Downtime = pause → ack.
//!
//! DESTINATION (`receive_startup`): the VM is built from the same config, paused before entering
//! the guest, and a thread reads pages into its RAM, loads the meta snapshot (`request_load_meta`),
//! then resumes. The destination's run loop services the load through the normal paused-loop
//! snapshot path.
//!
//! Wire format (single stream, big-endian-free little-endian):
//!   "EHYP-MIG1"                                      (9 bytes)
//!   pre-copy rounds:  tag=1, npages u32, [gpa u64, 4096 bytes]*
//!   final dirty set:  tag=2, npages u32, [gpa u64, 4096 bytes]*
//!   meta snapshot:    tag=3, len u32, bytes (EESNAP06 with zero RAM regions)
//!   ack:              tag=4
//!
//! Dirty-log granularity is the host page size (4 KiB on x86_64); the last partial page of a
//! slot is handled by its true length.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::control::VmContext;

const MAGIC: &[u8; 9] = b"EHYP-MIG1";
const TAG_PRECOPY: u8 = 1;
const TAG_FINAL: u8 = 2;
const TAG_META: u8 = 3;
const TAG_ACK: u8 = 4;
/// Stop pre-copy when a round has at most this many dirty pages (4 MiB) OR after MAX_ROUNDS.
const DIRTY_PAGE_THRESHOLD: usize = 1024;
const MAX_ROUNDS: usize = 20;

static STARTUP_LISTEN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Ask the next `MicroVm::run()` to start as a live-migration destination listening on `endpoint`
/// (`unix:/path` or `tcp:host:port`). The VM starts paused until migration completes.
pub fn set_startup_listen(endpoint: &str) {
    *STARTUP_LISTEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(endpoint.to_string());
}

pub fn take_startup_listen() -> Option<String> {
    STARTUP_LISTEN.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Parse an endpoint spec (`unix:/path` or `tcp:host:port`).
fn parse_endpoint(s: &str) -> std::io::Result<std::net::SocketAddr> {
    let a = s.strip_prefix("tcp:").unwrap_or(s);
    a.parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("bad endpoint {s}: {e}")))
}

/// Statistics returned by a successful [`send`].
#[derive(Debug, Clone, Default)]
pub struct MigrateStats {
    pub precopy_rounds: usize,
    pub precopy_pages: u64,
    pub final_pages: u64,
    pub meta_bytes: u64,
    /// Milliseconds between pausing the VM and the destination's ack (stop-and-copy downtime).
    pub downtime_ms: u128,
}

/// Per-slot info for dirty-log reads.
struct SlotInfo {
    slot: u32,
    gpa: u64,
    size: u64,
    host_base: *const u8,
}

unsafe impl Send for SlotInfo {}
unsafe impl Sync for SlotInfo {}

/// Enable dirty-page logging on every recorded RAM slot (the VM must be quiescent or this is a
/// slot re-register; KVM allows changing the flag while the VM exists). Uses the memory map for
/// each slot's host address.
fn enable_dirty_log(host: &crate::snapshot::HostCtx) -> Result<Vec<SlotInfo>, String> {
    use vm_memory::{GuestAddress, GuestMemoryBackend};
    let ctl = &host.ctl;
    let slots = ctl.ram_slots.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mem = host.memory.as_ref().ok_or("migration: no guest memory")?;
    let mut out = Vec::new();
    for (slot, gpa, size) in slots {
        let host_base = mem
            .get_host_address(GuestAddress(gpa))
            .map_err(|e| format!("migration: slot {slot} host address: {e}"))? as *const u8;
        host.vm
            .set_memory_slot(crate::hv::MemorySlot {
                slot,
                guest_phys_addr: gpa,
                memory_size: size,
                userspace_addr: host_base as u64,
                flags: crate::hv::MEM_LOG_DIRTY_PAGES,
            })
            .map_err(|e| format!("migration: enable dirty log slot {slot}: {e}"))?;
        out.push(SlotInfo { slot, gpa, size, host_base });
    }
    Ok(out)
}

/// Read+clear the dirty bitmap for all slots. Returns the list of dirty `(gpa, len)` pages (4 KiB
/// granularity; a trailing partial page uses its true length).
fn take_dirty_pages(host: &crate::snapshot::HostCtx, slots: &[SlotInfo]) -> Result<Vec<(u64, usize)>, String> {
    let page = 4096usize;
    let mut pages = Vec::new();
    for s in slots {
        let bitmap = host
            .vm
            .get_dirty_log(s.slot, s.size as usize)
            .map_err(|e| format!("migration: get_dirty_log slot {}: {e}", s.slot))?;
        for (wi, &word) in bitmap.iter().enumerate() {
            if word == 0 {
                continue;
            }
            for bit in 0..64 {
                if word & (1u64 << bit) == 0 {
                    continue;
                }
                let pidx = (wi * 64 + bit) as u64;
                let off = pidx * page as u64;
                if off >= s.size {
                    continue;
                }
                let len = ((s.size - off) as usize).min(page);
                pages.push((s.gpa + off, len));
            }
        }
    }
    Ok(pages)
}

fn write_pages(
    stream: &mut impl Write,
    tag: u8,
    pages: &[(u64, usize)],
    slots: &[SlotInfo],
) -> std::io::Result<u64> {
    stream.write_all(&[tag])?;
    stream.write_all(&(pages.len() as u32).to_le_bytes())?;
    let mut bytes = 0u64;
    for &(gpa, len) in pages {
        // Locate the slot hosting this page.
        let s = slots
            .iter()
            .find(|s| gpa >= s.gpa && gpa + len as u64 <= s.gpa + s.size)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "dirty page outside slots"))?;
        let off = (gpa - s.gpa) as usize;
        stream.write_all(&gpa.to_le_bytes())?;
        stream.write_all(&(len as u16).to_le_bytes())?;
        // SAFETY: [host_base+off, +len) lies inside the slot's guest RAM mapping.
        let data = unsafe { std::slice::from_raw_parts(s.host_base.add(off), len) };
        stream.write_all(data)?;
        bytes += len as u64;
    }
    stream.flush()?;
    Ok(bytes)
}

/// Sender entry point. `endpoint` is `unix:/path` or `tcp:host:port` of the destination.
pub fn send(ctl: &Arc<VmContext>, endpoint: &str) -> Result<MigrateStats, String> {
    let host = crate::snapshot::host_ctx(ctl).ok_or("migration: host context not installed (VM not running)")?;

    // Connect before pausing so connection errors leave the VM untouched.
    let mut stream: Box<dyn ReadWrite> = if let Some(path) = endpoint.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            Box::new(UnixStream::connect(path).map_err(|e| format!("migration connect {path}: {e}"))?)
        }
        #[cfg(not(unix))]
        {
            return Err("migration: unix endpoints are Unix-only".into());
        }
    } else {
        let sa = parse_endpoint(endpoint).map_err(|e| e.to_string())?;
        Box::new(std::net::TcpStream::connect(sa).map_err(|e| format!("migration connect {sa}: {e}"))?)
    };

    // Pause briefly to register dirty logging, then resume for the pre-copy rounds.
    ctl.pause_vm();
    let slots = enable_dirty_log(&host)?;
    ctl.resume_vm();

    stream
        .write_all(MAGIC)
        .map_err(|e| format!("migration write magic: {e}"))?;
    let mut stats = MigrateStats::default();
    // First pass: transfer the ENTIRE guest RAM (the initial state), while dirty logging is
    // already armed so every write during the dump is captured for the pre-copy rounds.
    {
        let page = 4096u64;
        let mut all = Vec::new();
        for s in &slots {
            let mut off = 0u64;
            while off < s.size {
                let len = ((s.size - off) as usize).min(page as usize);
                all.push((s.gpa + off, len));
                off += len as u64;
            }
        }
        let bytes = write_pages(&mut stream, TAG_PRECOPY, &all, &slots)
            .map_err(|e| format!("migration write initial RAM: {e}"))?;
        stats.precopy_rounds = 1;
        stats.precopy_pages = all.len() as u64;
        tracing::info!(pages = all.len(), bytes, "migration: initial full RAM pass");
    }
    let mut carry: Vec<(u64, usize)> = Vec::new();
    for round in 0..MAX_ROUNDS {
        std::thread::sleep(Duration::from_millis(20));
        let pages = take_dirty_pages(&host, &slots)?;
        if pages.is_empty() {
            continue;
        }
        if pages.len() <= DIRTY_PAGE_THRESHOLD {
            // Small enough: remember these pages (already read+cleared from KVM's bitmap) and fold
            // them into the final stop-and-copy set instead of shipping another pre-copy round.
            carry = pages;
            break;
        }
        let bytes = write_pages(&mut stream, TAG_PRECOPY, &pages, &slots)
            .map_err(|e| format!("migration write pages: {e}"))?;
        stats.precopy_rounds += 1;
        stats.precopy_pages += pages.len() as u64;
        tracing::info!(round, pages = pages.len(), bytes, "migration: pre-copy round");
        let _ = bytes;
    }

    // Stop-and-copy: pause, wait APs parked, flush remaining dirty pages, then the meta snapshot.
    ctl.pause_vm();
    let pause_at = Instant::now();
    crate::snapshot::wait_aps_parked(ctl);
    let mut final_pages = carry;
    final_pages.extend(take_dirty_pages(&host, &slots)?);
    write_pages(&mut stream, TAG_FINAL, &final_pages, &slots)
        .map_err(|e| format!("migration write final pages: {e}"))?;
    stats.final_pages = final_pages.len() as u64;

    let meta_path = std::env::temp_dir().join(format!("ehyp-migrate-meta-{}-{}.snap", std::process::id(), pause_at.elapsed().as_nanos()));
    let meta_path_s = meta_path.to_string_lossy().into_owned();
    crate::snapshot::request_save_meta(ctl, &meta_path_s);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(r) = crate::snapshot::take_result(ctl) {
            r.map_err(|e| format!("migration meta save: {e}"))?;
            break;
        }
        if Instant::now() >= deadline {
            ctl.resume_vm();
            return Err("migration meta save timed out".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let meta = std::fs::read(&meta_path).map_err(|e| format!("migration read meta: {e}"))?;
    let _ = std::fs::remove_file(&meta_path);
    stats.meta_bytes = meta.len() as u64;
    stream
        .write_all(&[TAG_META])
        .map_err(|e| format!("migration write meta tag: {e}"))?;
    stream
        .write_all(&(meta.len() as u32).to_le_bytes())
        .map_err(|e| format!("migration write meta len: {e}"))?;
    stream.write_all(&meta).map_err(|e| format!("migration write meta: {e}"))?;
    stream.flush().map_err(|e| format!("migration flush: {e}"))?;
    // Wait for the destination ack (it has loaded RAM + meta state).
    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack).map_err(|e| format!("migration read ack: {e}"))?;
    if ack[0] != TAG_ACK {
        ctl.resume_vm();
        return Err(format!("migration: bad ack tag {}", ack[0]));
    }
    stats.downtime_ms = pause_at.elapsed().as_millis();
    ctl.resume_vm();
    tracing::info!(stats = ?stats, "migration: complete");
    Ok(stats)
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Destination thread: accept/connect is reversed — the destination LISTENS, the source connects.
/// Called from `MicroVm::run()` when `--migration-listen` was set. The VM is paused by the caller
/// before this spawns; the thread writes pages into RAM, then requests a meta-only load and waits
/// for it to complete before the caller resumes the VM.
pub fn receive_startup(ctl: Arc<VmContext>, memory: Arc<vm_memory::GuestMemoryMmap>, endpoint: String) {
    std::thread::Builder::new()
        .name("ehyp-migration-recv".into())
        .spawn(move || {
            if let Err(e) = receive_inner(&ctl, &memory, &endpoint) {
                tracing::error!(err = %e, "migration receiver failed");
            }
        })
        .ok();
}

fn receive_inner(
    ctl: &Arc<VmContext>,
    memory: &Arc<vm_memory::GuestMemoryMmap>,
    endpoint: &str,
) -> Result<(), String> {
    use vm_memory::{Bytes, GuestAddress};
    let listener: Box<dyn AcceptStream> = if let Some(path) = endpoint.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(path);
            use std::os::unix::net::UnixListener;
            Box::new(UnixListener::bind(path).map_err(|e| format!("migration listen {path}: {e}"))?)
        }
        #[cfg(not(unix))]
        {
            return Err("migration: unix endpoints are Unix-only".into());
        }
    } else {
        let sa = parse_endpoint(endpoint).map_err(|e| e.to_string())?;
        Box::new(std::net::TcpListener::bind(sa).map_err(|e| format!("migration listen {sa}: {e}"))?)
    };
    tracing::info!(endpoint = %endpoint, "migration: destination listening (VM paused)");
    let mut stream = listener.accept_stream().map_err(|e| format!("migration accept: {e}"))?;
    let mut magic = [0u8; 9];
    stream.read_exact(&mut magic).map_err(|e| format!("migration read magic: {e}"))?;
    if &magic != MAGIC {
        return Err("migration: bad magic".into());
    }
    let mut total_pages = 0u64;
    // Read messages until the meta snapshot (tag 3).
    loop {
        let mut tag = [0u8; 1];
        stream.read_exact(&mut tag).map_err(|e| format!("migration read tag: {e}"))?;
        match tag[0] {
            TAG_PRECOPY | TAG_FINAL => {
                // replay tag check: read_pages expects the tag; since we consumed it, read count now.
                let mut nb = [0u8; 4];
                stream.read_exact(&mut nb).map_err(|e| format!("migration read npages: {e}"))?;
                let n = u32::from_le_bytes(nb) as usize;
                if n > 1 << 22 {
                    return Err("migration: absurd page count".into());
                }
                for _ in 0..n {
                    let mut gb = [0u8; 8];
                    stream.read_exact(&mut gb).map_err(|e| format!("migration read gpa: {e}"))?;
                    let gpa = u64::from_le_bytes(gb);
                    let mut lb = [0u8; 2];
                    stream.read_exact(&mut lb).map_err(|e| format!("migration read len: {e}"))?;
                    let len = u16::from_le_bytes(lb) as usize;
                    if len > 4096 {
                        return Err("migration: bad page len".into());
                    }
                    let mut data = vec![0u8; len];
                    stream.read_exact(&mut data).map_err(|e| format!("migration read page: {e}"))?;
                    memory
                        .write_slice(&data, GuestAddress(gpa))
                        .map_err(|e| format!("migration write ram {gpa:#x}: {e}"))?;
                    total_pages += 1;
                }
                tracing::debug!(pages = n, total_pages, "migration: pages received");
            }
            TAG_META => {
                let mut lb = [0u8; 4];
                stream.read_exact(&mut lb).map_err(|e| format!("migration meta len: {e}"))?;
                let len = u32::from_le_bytes(lb) as usize;
                if len > (1 << 30) {
                    return Err("migration: meta too large".into());
                }
                let mut meta = vec![0u8; len];
                stream.read_exact(&mut meta).map_err(|e| format!("migration meta bytes: {e}"))?;
                let meta_path = std::env::temp_dir()
                    .join(format!("ehyp-migrate-recv-meta-{}-{}.snap", std::process::id(), total_pages));
                let meta_path_s = meta_path.to_string_lossy().into_owned();
                std::fs::write(&meta_path, &meta).map_err(|e| format!("migration write meta file: {e}"))?;
                tracing::debug!(meta_len = meta.len(), path = %meta_path_s, "migration: loading meta snapshot");
                crate::snapshot::request_load_meta(ctl, &meta_path_s);
                let deadline = Instant::now() + Duration::from_secs(20);
                loop {
                    if let Some(r) = crate::snapshot::take_result(ctl) {
                        tracing::debug!(ok = r.is_ok(), "migration: meta load result");
                        r.map_err(|e| format!("migration meta load: {e}"))?;
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err("migration meta load timed out".into());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = std::fs::remove_file(&meta_path);
                stream.write_all(&[TAG_ACK]).map_err(|e| format!("migration ack: {e}"))?;
                stream.flush().ok();
                tracing::info!(total_pages, "migration: destination loaded; resuming VM");
                // The page stream + meta load completed on the run it was requested; the paused
                // run loop exits its pause loop only when `paused` clears. Also kick the BSP so it
                // re-enters KVM_RUN with the freshly loaded architectural state.
                ctl.wake_paused();
                ctl.resume_vm();
                tracing::debug!("migration: destination resumed");
                return Ok(());
            }
            other => return Err(format!("migration: unexpected tag {other}")),
        }
    }
}

trait AcceptStream {
    fn accept_stream(&self) -> std::io::Result<Box<dyn ReadWrite>>;
}
#[cfg(unix)]
impl AcceptStream for std::os::unix::net::UnixListener {
    fn accept_stream(&self) -> std::io::Result<Box<dyn ReadWrite>> {
        let (s, _) = self.accept()?;
        Ok(Box::new(s))
    }
}
impl AcceptStream for std::net::TcpListener {
    fn accept_stream(&self) -> std::io::Result<Box<dyn ReadWrite>> {
        let (s, _) = self.accept()?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s))
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        assert!(parse_endpoint("tcp:127.0.0.1:9000").is_ok());
        assert!(parse_endpoint("127.0.0.1:9000").is_ok());
        assert!(parse_endpoint("not-an-address").is_err());
    }

    #[test]
    fn magic_is_stable() {
        assert_eq!(MAGIC, b"EHYP-MIG1");
    }
}
