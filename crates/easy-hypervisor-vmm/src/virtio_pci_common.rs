//! Shared PCI virtio (modern, virtio 1.x) transport pieces.
//!
//! The three PCI virtio devices (blk, net, gpu) each carried their own copy of the same modern-PCI
//! transport: the `COMMON_OFF/NOTIFY_OFF/ISR_OFF/DEVICE_CFG_OFF` window offsets, `MsixEntry`, the
//! `u16_at/u32_at` helpers, and — most of all — a byte-for-byte re-implementation of the
//! `struct virtio_pci_common_cfg` image layout in `read_common`/`write_common` (the exact same field
//! offsets at 0x00..0x38, differing only in how many queues and where the feature/config bytes come
//! from). That layout is ABI and easy to get subtly wrong (a field at the wrong offset makes the driver
//! see 0 queues).
//!
//! This module owns that decode ONCE, in [`CommonCfg`] + [`read_common`] + [`write_common`], over a
//! neutral [`QueueSnap`] (a device builds it from whichever queue the driver selected). The device keeps
//! only its device-specific parts: the feature words, the config space bytes, and what a common-cfg
//! write means for its own queue/feature/status state — returned as a [`CommonWrite`] outcome so the
//! device applies it to its real fields. Behaviour matches the old per-device code exactly.

/// The modern-PCI virtio window offsets within the memory BAR.
pub const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg
pub const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
/// notify_off_multiplier advertised in the NOTIFY_CFG capability (QEMU's modern virtio-pci uses 4).
pub const NOTIFY_OFF_MULTIPLIER: u64 = 4;

/// Offset within the modern BAR of queue `q`'s notify register: `NOTIFY_OFF + q * multiplier`
/// (virtio 1.2 §4.1.4.4; the value written is the queue index). Every transport computes its
/// KVM ioeventfd address with this one helper so the registered address always matches the
/// capability the guest programs.
pub fn notify_off_for_queue(q: u32) -> u64 {
    NOTIFY_OFF + q as u64 * NOTIFY_OFF_MULTIPLIER
}
pub const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
pub const DEVICE_CFG_OFF: u64 = 0x3000; // device-specific config space

/// The `queue_size` we report before the driver programs one. `0` would make Linux's find_vqs read a
/// zero-size queue and fail probe; QEMU/Firecracker report the device max.
pub const DEFAULT_QUEUE_MAX: u16 = 256;

/// One MSI-X table entry (PCI MSI-X, 16 bytes). `masked()` reflects the vector-control mask bit.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct MsixEntry {
    pub msg_addr_lo: u32,
    pub msg_addr_hi: u32,
    pub msg_data: u32,
    pub vector_ctl: u32,
}

impl MsixEntry {
    /// Read the 16-byte table entry from an MSI-X BAR byte image at `off` (little-endian fields).
    pub fn parse(bytes: &[u8]) -> Self {
        MsixEntry {
            msg_addr_lo: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            msg_addr_hi: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            msg_data: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            vector_ctl: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }
    /// True if the function-mask bit (bit 31) or the per-vector mask bit (bit 0) is set.
    pub fn masked(&self) -> bool {
        self.vector_ctl & 1 != 0
    }
    /// The MSI message `(address, data)` this entry programs.
    pub fn message(&self) -> (u64, u32) {
        (((self.msg_addr_hi as u64) << 32) | self.msg_addr_lo as u64, self.msg_data)
    }
}

/// Serialize the full MSI-X state of a modern virtio-pci function (QEMU vmstate `virtio-pci`):
/// config vector, enable, function mask, table, per-queue vectors and pending MSIs. One helper
/// for every shell (generic VirtioPci, net, blk, blk-legacy, gpu) so snapshot/restore is uniform.
pub(crate) fn write_msix_state(w: &mut crate::snapshot::W, m: &MsixState) {
    w.u16(m.config_vector);
    w.bool(m.enable);
    w.bool(m.function_mask);
    write_msix(w, &m.table);
    w.u32(m.queue_vectors.len() as u32);
    for v in &m.queue_vectors { w.u16(*v); }
    w.u32(m.pending.len() as u32);
    for (a, d) in &m.pending { w.u64(*a); w.u32(*d); }
}

/// Read state written by [`write_msix_state`]. `table_len` is the destination table size.
pub(crate) fn read_msix_state(
    r: &mut crate::snapshot::R<'_>,
    table_len: usize,
) -> Option<(u16, bool, bool, Vec<MsixEntry>, Vec<u16>, Vec<(u64, u32)>)> {
    let cv = r.u16()?;
    let en = r.bool()?;
    let fm = r.bool()?;
    let mut table = vec![MsixEntry::default(); table_len];
    if !read_msix(r, &mut table) { return None; }
    let nv = r.u32()?;
    let mut qv = Vec::with_capacity(nv as usize);
    for _ in 0..nv { qv.push(r.u16()?); }
    let np = r.u32()?;
    let mut pmsi = Vec::with_capacity(np as usize);
    for _ in 0..np { pmsi.push((r.u64()?, r.u32()?)); }
    Some((cv, en, fm, table, qv, pmsi))
}

/// Serialize an MSI-X table for VM snapshots.
pub(crate) fn write_msix(w: &mut crate::snapshot::W, t: &[MsixEntry]) {
    w.u32(t.len() as u32);
    for e in t {
        w.u32(e.msg_addr_lo);
        w.u32(e.msg_addr_hi);
        w.u32(e.msg_data);
        w.u32(e.vector_ctl);
    }
}
/// Read an MSI-X table written by [`write_msix`].
pub(crate) fn read_msix(r: &mut crate::snapshot::R<'_>, t: &mut [MsixEntry]) -> bool {
    let Some(n) = r.u32() else { return false; };
    if n as usize != t.len() { return false; }
    for e in t.iter_mut() {
        let (Some(a), Some(b), Some(c), Some(d)) = (r.u32(), r.u32(), r.u32(), r.u32()) else { return false; };
        *e = MsixEntry { msg_addr_lo: a, msg_addr_hi: b, msg_data: c, vector_ctl: d };
    }
    true
}
/// Serialize a legacy queue struct's fields.
pub(crate) fn write_legacy_queue(
    w: &mut crate::snapshot::W,
    num: u16, ready: bool, desc: u64, avail: u64, used: u64, last_avail: u16, notify_off: u16,
) {
    w.u16(num); w.bool(ready); w.u64(desc); w.u64(avail); w.u64(used); w.u16(last_avail); w.u16(notify_off);
}
/// Read fields written by [`write_legacy_queue`].
pub(crate) fn read_legacy_queue(
    r: &mut crate::snapshot::R<'_>,
) -> Option<(u16, bool, u64, u64, u64, u16, u16)> {
    Some((r.u16()?, r.bool()?, r.u64()?, r.u64()?, r.u64()?, r.u16()?, r.u16()?))
}

pub fn u16_at(data: &[u8]) -> u16 {
    u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)])
}
pub fn u32_at(data: &[u8]) -> u32 {
    u32::from_le_bytes([
        data[0],
        *data.get(1).unwrap_or(&0),
        *data.get(2).unwrap_or(&0),
        *data.get(3).unwrap_or(&0),
    ])
}

/// The selected queue's transport words, snapshotted by the device for the common-cfg image.
#[derive(Clone, Copy, Default)]
pub struct QueueSnap {
    /// Driver-set queue size (0 before the driver programs it -> we report DEFAULT_QUEUE_MAX).
    pub size: u32,
    pub ready: bool,
    /// MSI-X vector the driver mapped for this queue (0xFFFF = none).
    pub msix_vector: u16,
    pub notify_off: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

/// The transport state the common-cfg decode reads/writes.
#[derive(Clone, Copy, Default)]
pub struct CommonCfg {
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    pub driver_features: u64,
    pub msix_config: u16,
    pub device_status: u8,
    pub config_generation: u8,
    pub queue_select: u16,
}

/// Build the 0x40-byte `virtio_pci_common_cfg` image and serve `data` from `off`.
/// `device_features` is the word for the current `device_feature_select` (device supplies it).
pub fn read_common(
    st: &CommonCfg,
    device_features: u32,
    num_queues: u16,
    q: QueueSnap,
    off: u64,
    data: &mut [u8],
) {
    let mut img = [0u8; 0x40];
    img[0x00..0x04].copy_from_slice(&st.device_feature_select.to_le_bytes());
    img[0x04..0x08].copy_from_slice(&device_features.to_le_bytes());
    img[0x08..0x0c].copy_from_slice(&st.driver_feature_select.to_le_bytes());
    let df = if st.driver_feature_select == 0 {
        (st.driver_features & 0xffff_ffff) as u32
    } else {
        (st.driver_features >> 32) as u32
    };
    img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
    img[0x10..0x12].copy_from_slice(&st.msix_config.to_le_bytes());
    img[0x12..0x14].copy_from_slice(&num_queues.to_le_bytes());
    img[0x14] = st.device_status;
    img[0x15] = st.config_generation;
    img[0x16..0x18].copy_from_slice(&st.queue_select.to_le_bytes());
    let qsize = if q.size == 0 { DEFAULT_QUEUE_MAX } else { q.size as u16 };
    img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
    img[0x1a..0x1c].copy_from_slice(&q.msix_vector.to_le_bytes());
    img[0x1c..0x1e].copy_from_slice(&(q.ready as u16).to_le_bytes());
    img[0x1e..0x20].copy_from_slice(&q.notify_off.to_le_bytes());
    img[0x20..0x28].copy_from_slice(&q.desc.to_le_bytes());
    img[0x28..0x30].copy_from_slice(&q.avail.to_le_bytes());
    img[0x30..0x38].copy_from_slice(&q.used.to_le_bytes());
    let o = off as usize;
    for (k, b) in data.iter_mut().enumerate() {
        *b = img.get(o + k).copied().unwrap_or(0);
    }
}

/// What a common-cfg write means for the device (applied against its own fields/queues).
pub enum CommonWrite {
    /// Nothing (unknown / read-only offset).
    None,
    SetDeviceFeatureSelect(u32),
    SetDriverFeatureSelect(u32),
    /// Driver negotiated `word`; `sel` picks which 32-bit half.
    SetDriverFeatures { sel: u32, word: u32 },
    SetDeviceStatus(u8),
    SetQueueSelect(u16),
    SetQueueSize(u16),
    SetQueueReady(bool),
    SetQueueMsixVector(u16),
    /// Program one of the queue address registers: (which 0=desc,1=avail,2=used, high_half, word).
    SetQueueAddr { which: u8, high: bool, word: u32 },
}

/// Decode a common-cfg write at `off` into a [`CommonWrite`] the device applies.
pub fn write_common(off: u64, data: &[u8]) -> CommonWrite {
    match off as usize {
        0x00 => CommonWrite::SetDeviceFeatureSelect(u32_at(data)),
        0x08 => CommonWrite::SetDriverFeatureSelect(u32_at(data)),
        0x0c => CommonWrite::SetDriverFeatures {
            sel: 0, // device supplies the current select when applying
            word: u32_at(data),
        },
        0x14 => {
            if data.is_empty() {
                CommonWrite::None
            } else {
                CommonWrite::SetDeviceStatus(data[0])
            }
        }
        0x16 => CommonWrite::SetQueueSelect(u16_at(data)),
        0x18 => CommonWrite::SetQueueSize(u16_at(data)),
        0x1a => CommonWrite::SetQueueMsixVector(u16_at(data)),
        0x1c => CommonWrite::SetQueueReady(u16_at(data) != 0),
        0x20 => CommonWrite::SetQueueAddr { which: 0, high: false, word: u32_at(data) },
        0x24 => CommonWrite::SetQueueAddr { which: 0, high: true, word: u32_at(data) },
        0x28 => CommonWrite::SetQueueAddr { which: 1, high: false, word: u32_at(data) },
        0x2c => CommonWrite::SetQueueAddr { which: 1, high: true, word: u32_at(data) },
        0x30 => CommonWrite::SetQueueAddr { which: 2, high: false, word: u32_at(data) },
        0x34 => CommonWrite::SetQueueAddr { which: 2, high: true, word: u32_at(data) },
        _ => CommonWrite::None,
    }
}

/// Apply a queue-address register write to a `(desc, avail, used)` triple.
pub fn apply_queue_addr(desc: &mut u64, avail: &mut u64, used: &mut u64, which: u8, high: bool, word: u32) {
    let slot = match which {
        0 => desc,
        1 => avail,
        _ => used,
    };
    if high {
        *slot = (*slot & 0xFFFF_FFFF) | ((word as u64) << 32);
    } else {
        *slot = (*slot & !0xFFFF_FFFF) | word as u64;
    }
}

/// Serve a read of `data.len()` bytes at MSI-X BAR `offset` from a table of `entries` (table occupies
/// `[0, entries*16)`, PBA after that reads as all-zero because these devices use only edge-triggered
/// vectors and never set a pending bit). This replaces the same hand-rolled (and in two devices
/// `unsafe` POD-cast) MSI-X BAR read each PCI virtio device carried.
pub fn msix_bar_read(entries: &[MsixEntry], offset: u64, data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        let o = offset as usize + i;
        let idx = o / 16;
        let field = o % 16;
        *b = if idx < entries.len() {
            let e = &entries[idx];
            let word = match field / 4 {
                0 => e.msg_addr_lo,
                1 => e.msg_addr_hi,
                2 => e.msg_data,
                _ => e.vector_ctl,
            };
            (word >> (8 * (field % 4))) as u8
        } else {
            0
        };
    }
}

/// Serve a write of `data` at MSI-X BAR `offset` into a table of `entries` (byte-granular, like the real
/// table). Writes past the table are ignored. Safe replacement for the `unsafe` POD-cast writes.
pub fn msix_bar_write(entries: &mut [MsixEntry], offset: u64, data: &[u8]) {
    for (i, &v) in data.iter().enumerate() {
        let o = offset as usize + i;
        let idx = o / 16;
        if idx >= entries.len() {
            continue;
        }
        let field = o % 16;
        let e = &mut entries[idx];
        let word = match field / 4 {
            0 => &mut e.msg_addr_lo,
            1 => &mut e.msg_addr_hi,
            2 => &mut e.msg_data,
            _ => &mut e.vector_ctl,
        };
        let shift = 8 * (field % 4);
        *word = (*word & !(0xFFu32 << shift)) | ((v as u32) << shift);
    }
}

/// Build the modern-PCI virtio capability chain (virtio vendor caps + optional MSI-X), placed at the
/// qemu-compatible offsets COMMON@0x40 -> NOTIFY@0x50 -> ISR@0x64 -> DEVICE_CFG@0x74 -> MSI-X@0x84.
///
/// Every PCI virtio device hand-built this exact chain (three near-identical ~55-line bodies with
/// different BAR numbers). The layout is ABI: OVMF's VirtioPciDeviceDxe and the Linux/BSD modern
/// drivers walk it, and a wrong `next` offset or a mis-stated table BAR breaks binding. This owns it
/// once.
///
/// - `modern_bar`: PCI BAR index holding the common/notify/isr/device windows.
/// - `msix_bar`:   PCI BAR index holding the MSI-X table (offset 0) and PBA (offset 0x1000).
/// - `include_msix`: when false the chain terminates at the device cap (net's no-MSI-X shape).
/// One shared-memory region to advertise as a `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` capability
/// (virtio 1.2 §4.1.4.7): `(shmid, bar, offset, length)`. The capability is a `virtio_pci_cap64`
/// (24 bytes) and chains BEFORE the MSI-X capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmemCap {
    pub id: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

/// MSI-X capability offset when `shmem_caps` are present: each shmem cap is 24 bytes starting at
/// `0x84`, and MSI-X follows the last one. With no shmem caps this is the classic `0x84`.
pub const MSIX_CAP_AT_BASE: u8 = 0x84;

pub fn msix_cap_at(shmem_caps: &[ShmemCap]) -> u8 {
    MSIX_CAP_AT_BASE + (shmem_caps.len() as u8) * 24
}

/// Classic `build_caps` with no shared-memory capabilities.
pub fn build_caps(
    modern_bar: u8,
    msix_bar: u8,
    msix_entries: u16,
    msix_enable: bool,
    msix_function_mask: bool,
    include_msix: bool,
) -> Vec<u8> {
    build_caps_at(
        modern_bar, msix_bar, msix_entries, msix_enable, msix_function_mask, include_msix,
        COMMON_OFF as u32, NOTIFY_OFF as u32, ISR_OFF as u32, DEVICE_CFG_OFF as u32, 4,
        0x40, 0x100, &[],
    )
}

/// `build_caps` with optional `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` (cfg_type 8) entries inserted
/// between the device-config capability and MSI-X.
pub fn build_caps_shmem(
    modern_bar: u8,
    msix_bar: u8,
    msix_entries: u16,
    msix_enable: bool,
    msix_function_mask: bool,
    include_msix: bool,
    shmem_caps: &[ShmemCap],
) -> Vec<u8> {
    build_caps_at(
        modern_bar, msix_bar, msix_entries, msix_enable, msix_function_mask, include_msix,
        COMMON_OFF as u32, NOTIFY_OFF as u32, ISR_OFF as u32, DEVICE_CFG_OFF as u32, 4,
        0x40, 0x100, shmem_caps,
    )
}

/// Like [`build_caps`] but with explicit window offsets inside the modern BAR, a notify multiplier,
/// the first config-capability offset, the small-window length, and optional shared-memory caps.
/// qemu's virtio-vga keeps the modern windows at the END of its modern BAR (common 0x1000 / isr
/// 0x1800 / device 0x2000 / notify 0x3000, multiplier 4) so the first 0x1000 bytes stay free for
/// the stdvga MMIO registers at 0x500.
#[allow(clippy::too_many_arguments)]
pub fn build_caps_at(
    modern_bar: u8,
    msix_bar: u8,
    msix_entries: u16,
    msix_enable: bool,
    msix_function_mask: bool,
    include_msix: bool,
    common_off: u32,
    notify_off: u32,
    isr_off: u32,
    device_off: u32,
    notify_mult: u32,
    common_at: u8,
    small_win_len: u32,
    shmem_caps: &[ShmemCap],
) -> Vec<u8> {
    let notify_at: u8 = common_at + 16; // 0x50
    let isr_at: u8 = notify_at + 20; // 0x64
    let device_at: u8 = isr_at + 16; // 0x74
    let shmem_at: u8 = device_at + 16; // 0x84
    let msix_at: u8 = shmem_at + (shmem_caps.len() as u8) * 24;

    let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
        let mut c = vec![0u8; 16];
        c[0] = 0x09; // PCI_CAP_ID_VNDR
        c[1] = next;
        c[2] = 16; // cap_len
        c[3] = cfg_type;
        c[4] = modern_bar;
        c[8..12].copy_from_slice(&off.to_le_bytes());
        c[12..16].copy_from_slice(&len.to_le_bytes());
        c
    };

    let mut caps: Vec<u8> = Vec::new();
    caps.extend_from_slice(&cap(1, common_off, small_win_len, notify_at));
    {
        let mut c = cap(2, notify_off, 0x1000, isr_at);
        c[2] = 20; // cap_len (notify_cap = cap + u32 multiplier)
        // QEMU's modern virtio-pci uses 4 (each queue's notify register is 4-byte spaced); some
        // drivers (Solaris vtionet) derive the queue address with the multiplier read from the cap
        // and did not touch TX/ctrl queues when we reported 1. Match QEMU.
        c.extend_from_slice(&notify_mult.to_le_bytes()); // notify_off_multiplier
        caps.extend_from_slice(&c);
    }
    caps.extend_from_slice(&cap(3, isr_off, small_win_len, device_at));
    let shmem_next = if shmem_caps.is_empty() {
        if include_msix { msix_at } else { 0 }
    } else {
        shmem_at
    };
    caps.extend_from_slice(&cap(4, device_off, 0x1000, shmem_next));

    for (i, sc) in shmem_caps.iter().enumerate() {
        let next = if i + 1 < shmem_caps.len() { shmem_at + (i as u8 + 1) * 24 } else if include_msix { msix_at } else { 0 };
        let mut c = vec![0u8; 24];
        c[0] = 0x09; // PCI_CAP_ID_VNDR
        c[1] = next;
        c[2] = 24; // cap_len (virtio_pci_cap64)
        c[3] = 8; // VIRTIO_PCI_CAP_SHARED_MEMORY_CFG
        c[4] = sc.bar;
        c[5] = sc.id;
        c[8..12].copy_from_slice(&sc.offset.to_le_bytes());
        c[12..16].copy_from_slice(&sc.length.to_le_bytes());
        c[16..20].copy_from_slice(&0u32.to_le_bytes()); // offset_hi
        c[20..24].copy_from_slice(&0u32.to_le_bytes()); // length_hi
        caps.extend_from_slice(&c);
    }

    if include_msix {
        let mut c = vec![0u8; 12];
        c[0] = 0x11; // PCI_CAP_ID_MSIX
        c[1] = 0x00; // next: end of chain
        let mut mc: u16 = msix_entries.saturating_sub(1); // Table Size = N-1
        if msix_function_mask {
            mc |= 1 << 14;
        }
        if msix_enable {
            mc |= 1 << 15;
        }
        c[2..4].copy_from_slice(&mc.to_le_bytes());
        // Table at msix_bar offset 0, PBA at msix_bar offset 0x1000 (both 8-byte aligned).
        let tbl: u32 = msix_bar as u32;
        let pba: u32 = msix_bar as u32 | 0x1000;
        c[4..8].copy_from_slice(&tbl.to_le_bytes());
        c[8..12].copy_from_slice(&pba.to_le_bytes());
        caps.extend_from_slice(&c);
    }
    caps
}

/// Which modern-PCI window a BAR `offset` falls in, with the offset within that window (0..0x100).
/// The four windows are laid out back-to-back at COMMON/NOTIFY/ISR/DEVICE_CFG_OFF. Every PCI virtio
/// device repeated these exact four range guards in both its read and write arm; this names them once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Window {
    Common(u64),
    Notify(u64),
    Isr(u64),
    DeviceCfg(u64),
    /// Anything outside the four windows.
    Other,
}

pub fn classify(offset: u64) -> Window {
    let win = |base: u64| -> Option<u64> {
        if offset >= base && offset < base + 0x100 {
            Some(offset - base)
        } else {
            None
        }
    };
    if let Some(o) = win(COMMON_OFF) {
        Window::Common(o)
    } else if let Some(o) = win(NOTIFY_OFF) {
        Window::Notify(o)
    } else if let Some(o) = win(ISR_OFF) {
        Window::Isr(o)
    } else if let Some(o) = win(DEVICE_CFG_OFF) {
        Window::DeviceCfg(o)
    } else {
        Window::Other
    }
}

/// Serve `data` read at `i` from a device-config byte image `cfg` (zero past the end). All three PCI
/// virtio devices had this identical device-config read body.
pub fn serve_bytes(cfg: &[u8], i: usize, data: &mut [u8]) {
    for (k, b) in data.iter_mut().enumerate() {
        *b = cfg.get(i + k).copied().unwrap_or(0);
    }
}

/// Resolve the MSI message to raise for virtqueue `qidx`: look up the vector the driver mapped for that
/// queue, index the MSI-X table, skip NO_VECTOR / masked / unprogrammed entries, and return the
/// `(address, data)` to deliver. Returns `None` when nothing should be raised (MSI-X disabled or
/// function masked). This is the shared core of every device's `raise_queue_msix`.
pub fn msi_for(
    table: &[MsixEntry],
    queue_vectors: &[u16],
    qidx: usize,
    msix_enable: bool,
    msix_function_mask: bool,
) -> Option<(u64, u32)> {
    if !msix_enable || msix_function_mask {
        return None;
    }
    let v = *queue_vectors.get(qidx)? as usize;
    if v >= table.len() {
        return None; // NO_VECTOR
    }
    let e = &table[v];
    if e.masked() {
        return None;
    }
    let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
    if addr == 0 {
        return None;
    }
    Some((addr, e.msg_data))
}

/// The 12-byte PCI MSI-X capability image (PCI 3.0 6.8.2), with the LIVE Message Control bits
/// (enable / function-mask) and the table/PBA BAR+offset encoding. Devices serve this from a byte
/// offset within the capability (`off - 0x84`); it must match what [`build_caps`] emits. All three PCI
/// virtio devices re-built this identical image in their `config_read`.
pub fn msix_cap(msix_bar: u8, msix_entries: u16, msix_enable: bool, msix_function_mask: bool) -> [u8; 12] {
    let mut c = [0u8; 12];
    c[0] = 0x11; // PCI_CAP_ID_MSIX
    c[1] = 0x00; // next: end of chain
    let mut mc: u16 = msix_entries.saturating_sub(1); // Table Size = N-1
    if msix_function_mask {
        mc |= 1 << 14;
    }
    if msix_enable {
        mc |= 1 << 15;
    }
    c[2..4].copy_from_slice(&mc.to_le_bytes());
    // Table at msix_bar offset 0, PBA at msix_bar offset 0x1000 (8-byte aligned, as required).
    let tbl: u32 = msix_bar as u32;
    let pba: u32 = msix_bar as u32 | 0x1000;
    c[4..8].copy_from_slice(&tbl.to_le_bytes());
    c[8..12].copy_from_slice(&pba.to_le_bytes());
    c
}

/// The PCI BAR index holding the modern virtio windows (common/notify/isr/device). In the transitional
/// shape the legacy 0.9.5 I/O window takes BAR0, so the modern windows live at BAR1; a modern-only
/// (or legacy-only) device keeps them at BAR0. Shared by blk and net, whose layouts are identical here.
pub fn modern_bar_index(transitional: bool) -> u8 {
    if transitional {
        1
    } else {
        0
    }
}

/// The PCI BAR index holding the MSI-X table+PBA: BAR2 when transitional (after the legacy I/O BAR0 and
/// the modern windows BAR1), otherwise BAR1. Shared by blk and net.
pub fn msix_bar_index(transitional: bool) -> u8 {
    if transitional {
        2
    } else {
        1
    }
}

/// Shared MSI-X state for a PCI virtio function: the table, the per-queue vectors, enable/function-mask,
/// pending MSIs and the MSI-X capability location. All five PCI virtio devices (blk, blk-legacy, net,
/// gpu, generic `VirtioPci<D>`) carried their own copy of this state and the same read/write/raise
/// helpers; this owns it once.
///
/// `table_size` = 1 config vector + N queue vectors (the device decides N; `queue_vectors` is the queue
/// count). `msix_bar` is the BAR holding the table (offset 0) + PBA (offset 0x1000). `cap_at` is the
/// config-space offset of the 12-byte MSI-X capability (0x84 = modern chain without shmem, 0x98 for the
/// transitional blk/net chains).
#[derive(Clone, Debug)]
pub struct MsixState {
    pub enable: bool,
    pub function_mask: bool,
    pub table: Vec<MsixEntry>,
    /// Per-queue vector (0xFFFF = none). Length = queue count.
    pub queue_vectors: Vec<u16>,
    /// Pending MSI messages the run loop drains (one per raised queue; net MQ can arm several).
    pub pending: Vec<(u64, u32)>,
    /// BAR index holding the MSI-X table + PBA (used for the capability image).
    pub msix_bar: u8,
    /// Config-space offset of the MSI-X capability.
    pub cap_at: u8,
    /// Some devices expose the config vector separately (generic virtio-pci's msix_config field).
    pub config_vector: u16,
    /// Optional config-change pending vector (generic virtio-pci uses it for config interrupts).
    pub config_pending: Option<(u64, u32)>,
}

impl MsixState {
    /// Build with `table_entries` (config + queues) and `queue_vectors` per-queue vectors.
    pub fn new(msix_bar: u8, cap_at: u8, table_entries: usize, queue_vectors: usize) -> Self {
        MsixState {
            enable: false,
            function_mask: false,
            table: vec![MsixEntry::default(); table_entries],
            queue_vectors: vec![0xffff; queue_vectors],
            pending: Vec::new(),
            msix_bar,
            cap_at,
            config_vector: 0xffff,
            config_pending: None,
        }
    }

    /// True when MSI-X may deliver: enabled and not function-masked.
    pub fn active(&self) -> bool {
        self.enable && !self.function_mask
    }

    /// Resolve the MSI message for queue `qidx` (None when MSI-X is off/masked/unprogrammed).
    pub fn msi_for_queue(&self, qidx: usize) -> Option<(u64, u32)> {
        msi_for(&self.table, &self.queue_vectors, qidx, self.enable, self.function_mask)
    }

    /// Resolve the config-change MSI message (None when disabled/unmapped/masked).
    pub fn msi_for_config(&self) -> Option<(u64, u32)> {
        if !self.active() {
            return None;
        }
        let v = self.config_vector as usize;
        let e = self.table.get(v)?;
        if e.masked() {
            return None;
        }
        let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
        if addr == 0 {
            return None;
        }
        Some((addr, e.msg_data))
    }

    /// Read the MSI-X table+PBA BAR bytes (returns true when `offset` falls in the table/PBA space;
    /// data is zero-filled for the PBA and out-of-range offsets).
    pub fn bar_read(&self, offset: u64, data: &mut [u8]) -> bool {
        if offset >= 0x2000 {
            for b in data.iter_mut() { *b = 0; }
            return true;
        }
        msix_bar_read(&self.table, offset, data);
        true
    }

    /// Write the MSI-X table BAR bytes; returns true when the table was updated (caller bumps its
    /// irq_gen).
    pub fn bar_write(&mut self, offset: u64, data: &[u8]) -> bool {
        if offset >= 0x2000 {
            return false;
        }
        msix_bar_write(&mut self.table, offset, data);
        true
    }

    /// Serve the live 12-byte MSI-X capability (`off` = config-space offset): the Message Control
    /// enable/function-mask bits are live, the rest is static.
    pub fn read_cap(&self, off: u8) -> Option<u8> {
        if off < self.cap_at || off >= self.cap_at + 12 {
            return None;
        }
        let c = msix_cap(self.msix_bar, self.table.len() as u16, self.enable, self.function_mask);
        Some(c[(off - self.cap_at) as usize])
    }

    /// Accept a write to the live Message Control field (enable bit 15, function mask bit 14).
    /// Returns true when the message control changed.
    pub fn write_cap(&mut self, off: u8, val: u8) -> bool {
        if off == self.cap_at + 3 {
            self.enable = val & 0x80 != 0;
            self.function_mask = val & 0x40 != 0;
            return true;
        }
        false
    }

    /// Record a queue completion MSI (appends to `pending`).
    pub fn raise_queue(&mut self, qidx: usize) {
        if let Some(msg) = self.msi_for_queue(qidx) {
            self.pending.push(msg);
        }
    }

    /// Record a config-change MSI.
    pub fn raise_config(&mut self) {
        if let Some(msg) = self.msi_for_config() {
            self.config_pending = Some(msg);
        }
    }

    /// Take the next pending MSI (queue interrupts first, then config-change).
    pub fn take_pending(&mut self) -> Option<(u64, u32)> {
        if !self.pending.is_empty() {
            return Some(self.pending.remove(0));
        }
        self.config_pending.take()
    }

    /// Reset to power-on MSI-X state (vectors none, table cleared, disabled).
    pub fn reset(&mut self) {
        self.enable = false;
        self.function_mask = false;
        for e in self.table.iter_mut() { *e = MsixEntry::default(); }
        for v in self.queue_vectors.iter_mut() { *v = 0xffff; }
        self.pending.clear();
        self.config_pending = None;
    }
}

/// Shared warm-reset (0xCF9 / machine reset) for a modern virtio-pci function: QEMU's
/// `virtio_pci_reset` clears the common config (device status 0, feature selects, queue select),
/// drops MSI-X state (enable, function mask, table, queue vectors, pending) and deasserts INTx.
/// The device-specific part is left to the caller (queues/device state via `VirtioDevice::reset`).
/// Returns the cleared common-config fields so each shell can write them back to its own struct.
pub struct CommonReset {
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    pub driver_features: u64,
    pub device_status: u8,
    pub config_generation: u8,
    pub queue_select: u16,
}

pub fn reset_common(msix: &mut MsixState) -> CommonReset {
    msix.config_vector = 0xffff;
    msix.reset();
    CommonReset {
        device_feature_select: 0,
        driver_feature_select: 0,
        driver_features: 0,
        device_status: 0,
        config_generation: 0,
        queue_select: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msix_state_snapshot_roundtrip() {
        let mut m = MsixState::new(1, 0x84, 3, 2);
        m.enable = true;
        m.function_mask = true;
        m.config_vector = 1;
        m.queue_vectors = vec![2, 0xffff];
        m.table[1] = MsixEntry { msg_addr_lo: 0xfee0_0000, msg_addr_hi: 0, msg_data: 0x41, vector_ctl: 0 };
        m.pending.push((0xfee0_0000, 0x41));
        let mut w = crate::snapshot::W::new();
        write_msix_state(&mut w, &m);
        let bytes = w.finished();
        let mut r = crate::snapshot::R::new(&bytes);
        let (cv, en, fm, table, qv, pmsi) = read_msix_state(&mut r, 3).unwrap();
        assert_eq!((cv, en, fm), (1, true, true));
        assert_eq!(table[1].msg_data, 0x41);
        assert_eq!(qv, vec![2, 0xffff]);
        assert_eq!(pmsi, vec![(0xfee0_0000, 0x41)]);
    }

    #[test]
    fn common_image_places_fields_at_real_offsets() {
        let st = CommonCfg {
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0xdead_beef_0000_0042,
            msix_config: 0,
            device_status: 0x0f,
            config_generation: 3,
            queue_select: 1,
        };
        let q = QueueSnap { size: 0, ready: true, msix_vector: 0xffff, notify_off: 1, desc: 0x1000, avail: 0x2000, used: 0x3000 };
        let mut b = [0u8; 4];
        // num_queues@0x12
        read_common(&st, 0xABCD, 3, q, 0x12, &mut b);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 3);
        // device_status@0x14
        read_common(&st, 0, 3, q, 0x14, &mut b);
        assert_eq!(b[0], 0x0f);
        // queue_size@0x18 reports DEFAULT_QUEUE_MAX when size==0
        read_common(&st, 0, 3, q, 0x18, &mut b);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), DEFAULT_QUEUE_MAX);
        // queue_desc@0x20 (u64)
        let mut b8 = [0u8; 8];
        read_common(&st, 0, 3, q, 0x20, &mut b8);
        assert_eq!(u64::from_le_bytes(b8), 0x1000);
        // driver_features word (sel 0 -> low 32 = 0x42)
        read_common(&st, 0, 3, q, 0x0c, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x42);
    }

    #[test]
    fn write_decode_maps_offsets() {
        assert!(matches!(write_common(0x00, &1u32.to_le_bytes()), CommonWrite::SetDeviceFeatureSelect(1)));
        assert!(matches!(write_common(0x14, &[0x0f]), CommonWrite::SetDeviceStatus(0x0f)));
        assert!(matches!(write_common(0x16, &2u16.to_le_bytes()), CommonWrite::SetQueueSelect(2)));
        assert!(matches!(write_common(0x1c, &1u16.to_le_bytes()), CommonWrite::SetQueueReady(true)));
        assert!(matches!(write_common(0x38, &0u32.to_le_bytes()), CommonWrite::None));
        assert!(matches!(write_common(0x20, &0u32.to_le_bytes()), CommonWrite::SetQueueAddr { which: 0, high: false, .. }));
    }

    #[test]
    fn queue_addr_write_splits_low_high() {
        let (mut d, mut a, mut u) = (0u64, 0u64, 0u64);
        apply_queue_addr(&mut d, &mut a, &mut u, 0, false, 0x1234_5678);
        apply_queue_addr(&mut d, &mut a, &mut u, 0, true, 0x9abc_def0);
        assert_eq!(d, 0x9abc_def0_1234_5678);
    }

    #[test]
    fn msix_entry_message_and_mask() {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        b[4..8].copy_from_slice(&0x2u32.to_le_bytes());
        b[8..12].copy_from_slice(&0x41u32.to_le_bytes());
        b[12..16].copy_from_slice(&0u32.to_le_bytes());
        let e = MsixEntry::parse(&b);
        assert_eq!(e.message(), (0x2_0000_1000, 0x41));
        assert!(!e.masked());
    }
    #[test]
    fn msix_bar_read_write_roundtrip() {
        let mut tbl = [MsixEntry::default(); 2];
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x2u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0x41u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0u32.to_le_bytes());
        msix_bar_write(&mut tbl, 16, &bytes);
        // PBA area (>= entries*16) writes are ignored.
        msix_bar_write(&mut tbl, 0x1000, &[0xff; 4]);
        let mut out = [0u8; 16];
        msix_bar_read(&tbl, 16, &mut out);
        assert_eq!(out, bytes);
        assert_eq!(tbl[1].msg_data, 0x41);
        let mut one = [0u8; 1];
        msix_bar_read(&tbl, 0, &mut one);
        assert_eq!(one[0], 0);
    }

    #[test]
    fn cap_chain_layout_and_termination() {
        // The blob is the packed concatenation the PCI layer drops at config offset 0x40:
        //   COMMON(16) NOTIFY(20) ISR(16) DEVICE(16) MSI-X(12) = 80 bytes.
        // Each cap's `next` byte is the ABSOLUTE config-space offset of the following cap.
        let caps = build_caps(0, 1, 2, false, false, true);
        assert_eq!(caps.len(), 80);
        assert_eq!(&caps[0..4], &[0x09, 0x50, 16, 1]); // COMMON id, next=0x50, len, cfg_type=1
        assert_eq!(&caps[16..20], &[0x09, 0x64, 20, 2]); // NOTIFY next=0x64, len 20, cfg_type=2
        assert_eq!(&caps[36..40], &[0x09, 0x74, 16, 3]); // ISR next=0x74
        assert_eq!(&caps[52..56], &[0x09, 0x84, 16, 4]); // DEVICE next=0x84
        assert_eq!(caps[68], 0x11); // MSI-X id
        assert_eq!(caps[69], 0x00); // end of chain
        // MSI-X: table BAR1 offset 0, PBA BAR1 offset 0x1000, Table Size = N-1 = 1.
        assert_eq!(caps[72], 1); // table BAR index
        assert_eq!(u32::from_le_bytes([caps[76], caps[77], caps[78], caps[79]]), 1 | 0x1000);
        assert_eq!(u16::from_le_bytes([caps[70], caps[71]]) & 0x07ff, 1);
    }

    #[test]
    fn cap_chain_without_msix_terminates_at_device() {
        let caps = build_caps(0, 0, 3, false, false, false);
        assert_eq!(caps.len(), 52 + 16); // COMMON+NOTIFY+ISR+DEVICE, no MSI-X
        assert_eq!(&caps[52..56], &[0x09, 0x00, 16, 4]); // DEVICE next=0 terminates the chain
    }

    #[test]
    fn classify_windows() {
        assert_eq!(classify(COMMON_OFF), Window::Common(0));
        assert_eq!(classify(COMMON_OFF + 0x0c), Window::Common(0x0c));
        assert_eq!(classify(NOTIFY_OFF + 2), Window::Notify(2));
        assert_eq!(classify(ISR_OFF), Window::Isr(0));
        assert_eq!(classify(DEVICE_CFG_OFF + 4), Window::DeviceCfg(4));
        assert_eq!(classify(0x0800), Window::Other); // gap between windows
        assert_eq!(classify(0x4000), Window::Other);
    }

    #[test]
    fn serve_bytes_zero_pads() {
        let cfg = [1u8, 2, 3];
        let mut out = [0xffu8; 5];
        serve_bytes(&cfg, 1, &mut out);
        assert_eq!(out, [2, 3, 0, 0, 0]);
    }

    #[test]
    fn msi_for_resolves_vector() {
        let mut table = [MsixEntry::default(); 2];
        table[1] = MsixEntry { msg_addr_lo: 0x1000, msg_addr_hi: 0, msg_data: 0x41, vector_ctl: 0 };
        let vectors = [1u16, 0xffff];
        assert_eq!(msi_for(&table, &vectors, 0, true, false), Some((0x1000, 0x41)));
        assert_eq!(msi_for(&table, &vectors, 1, true, false), None); // NO_VECTOR
        assert_eq!(msi_for(&table, &vectors, 0, false, false), None); // MSI-X off
        let mut masked = table;
        masked[1].vector_ctl = 1;
        assert_eq!(msi_for(&masked, &vectors, 0, true, false), None); // masked entry
    }

    #[test]
    fn msix_cap_live_bits_and_bar() {
        let c = msix_cap(1, 2, true, true);
        assert_eq!(c[0], 0x11);
        let mc = u16::from_le_bytes([c[2], c[3]]);
        assert_eq!(mc & 0x07ff, 1); // Table Size = 2-1
        assert_ne!(mc & (1 << 15), 0); // enable
        assert_ne!(mc & (1 << 14), 0); // function mask
        assert_eq!(u32::from_le_bytes([c[4], c[5], c[6], c[7]]), 1); // table BAR1 off 0
        assert_eq!(u32::from_le_bytes([c[8], c[9], c[10], c[11]]), 1 | 0x1000); // PBA BAR1 off 0x1000
    }

    #[test]
    fn msix_state_lifecycle_and_cap_read_write() {
        let mut m = MsixState::new(4, 0x84, 3, 2);
        assert!(!m.active(), "disabled by default");
        assert!(m.read_cap(0x84).is_some());
        assert!(m.read_cap(0x83).is_none());
        // Enable via Message Control high byte (bit 15), then function mask (bit 14).
        assert!(m.write_cap(0x84 + 3, 0x80));
        assert!(m.active());
        let c = m.read_cap(0x84 + 3).unwrap();
        assert_eq!(c & 0x80, 0x80, "enable bit reads back");
        assert!(m.write_cap(0x84 + 3, 0xc0));
        assert!(!m.active(), "function masked");
        assert!(m.write_cap(0x84 + 3, 0x80));
        // Program queue 0 vector 1 -> entry 1.
        m.queue_vectors[0] = 1;
        m.table[1] = MsixEntry { msg_addr_lo: 0xfee0_0000, msg_addr_hi: 0, msg_data: 0x41, vector_ctl: 0 };
        m.raise_queue(0);
        assert_eq!(m.take_pending(), Some((0xfee0_0000, 0x41)));
        assert_eq!(m.take_pending(), None);
        // Unmapped vector -> nothing raised.
        m.queue_vectors[1] = 0xffff;
        m.raise_queue(1);
        assert_eq!(m.take_pending(), None);
        // Config vector + raise_config.
        m.config_vector = 2;
        m.table[2] = MsixEntry { msg_addr_lo: 0xfee0_0000, msg_addr_hi: 0, msg_data: 0x42, vector_ctl: 0 };
        m.raise_config();
        assert_eq!(m.take_pending(), Some((0xfee0_0000, 0x42)));
        // BAR write/read round-trip through the shared helper.
        let mut b = [0u8; 4];
        m.bar_write(16 + 8, &0x7bu32.to_le_bytes());
        m.bar_read(16 + 8, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x7b);
        // Reset clears enabled/vectors/table/pending.
        m.reset();
        assert!(!m.active());
        assert_eq!(m.queue_vectors, vec![0xffff, 0xffff]);
        assert_eq!(m.take_pending(), None);
    }

    #[test]
    fn bar_indices_by_shape() {
        // Transitional: legacy BAR0, modern BAR1, MSI-X BAR2.
        assert_eq!(modern_bar_index(true), 1);
        assert_eq!(msix_bar_index(true), 2);
        // Modern-only / legacy-only: modern windows BAR0, MSI-X BAR1.
        assert_eq!(modern_bar_index(false), 0);
        assert_eq!(msix_bar_index(false), 1);
    }

}
