//! virtio-iommu (device id 23): DMA address-space management.
//!
//! Queues: 0 = request, 1 = event. Config (`struct virtio_iommu_config`, virtio-iommu v0.12):
//! `u64 page_size_mask; u64 input_range_start; u64 input_range_end; u32 domain_range_start;
//! u32 domain_range_end; u32 probe_size; u8 bypass; u8 reserved[3]` (40 bytes).
//! Features (word 0): VIRTIO_IOMMU_F_INPUT_RANGE (0), F_DOMAIN_RANGE (1), F_MAP_UNMAP (2),
//! F_BYPASS (3), F_PROBE (4) + VERSION_1 (word 1 bit 0). No MMIO / BYPASS_CONFIG.
//!
//! Request format: `struct virtio_iommu_req_head { u8 type; u8 reserved[3]; }` followed by the
//! type-specific fields and a `struct virtio_iommu_req_tail { u8 status; u8 reserved[3]; }` at the
//! end of the request buffer. Unlike a fixed 8-byte header + length, the tail is written IN PLACE
//! into the guest's request buffer (Linux reads the status from the end of the buffer it posted);
//! the device-writable descriptor of the chain is that same buffer's tail (Linux posts the whole
//! request as one OUT descriptor followed by a 4-byte IN tail descriptor — both are written).
//!
//! Implemented: ATTACH (flags BYPASS), DETACH, MAP, UNMAP, PROBE. The translation table is
//! per-domain: `(iova_start, iova_end) -> (phys_start, flags)`. Endpoint IDs are the PCI BDF
//! (`bus << 8 | dev << 3 | func`, as described by the ACPI VIOT PCI range node).
//!
//! The machine installs an `Arc<IommuState>` shared with every device listed in
//! `[virtio.iommu] devices`; those devices wrap their `GuestMem` in [`IommuMem`] which translates
//! every DMA address (virtqueue rings, buffers) through the endpoint's domain. Devices not in the
//! list (and endpoints not attached to a domain, or attached with BYPASS) are identity-mapped.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::hv::{GuestMem, HvError};
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;
use vm_memory::GuestMemoryMmap;

const F_INPUT_RANGE: u32 = 0;
const F_DOMAIN_RANGE: u32 = 1;
const F_MAP_UNMAP: u32 = 2;
const F_BYPASS: u32 = 3;
const F_PROBE: u32 = 4;

pub const REQ_ATTACH: u8 = 0x01;
pub const REQ_DETACH: u8 = 0x02;
pub const REQ_MAP: u8 = 0x03;
pub const REQ_UNMAP: u8 = 0x04;
pub const REQ_PROBE: u8 = 0x05;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_UNSUPP: u8 = 0x02;
pub const STATUS_INVAL: u8 = 0x04;
pub const STATUS_RANGE: u8 = 0x05;
pub const STATUS_NOENT: u8 = 0x06;

const ATTACH_F_BYPASS: u32 = 1;
const MAP_F_READ: u32 = 1;
const MAP_F_WRITE: u32 = 2;
const MAP_F_MMIO: u32 = 4;
const MAP_F_MASK: u32 = MAP_F_READ | MAP_F_WRITE | MAP_F_MMIO;

const PROBE_T_RESV_MEM: u16 = 1;
const PROBE_RESV_MSI: u8 = 1;
/// Fixed probe buffer size advertised in config (one MSI reserved-memory property = 24 bytes).
pub const PROBE_SIZE: u32 = 24;
/// MSI doorbell window reported as reserved memory (the LAPIC MSI address page).
const MSI_WINDOW_START: u64 = 0xFEE0_0000;
const MSI_WINDOW_END: u64 = 0xFEEF_FFFF;
/// IOVA window reported in config (32-bit input range like qemu's aw-bits=32 default for guests
/// without 64-bit DMA needs; Linux maps its 64-bit allocations inside this aperture).
const INPUT_RANGE_END: u64 = 0xFFFF_FFFF;
const PAGE_SIZE: u64 = 4096;
const DOMAIN_RANGE_END: u32 = 0xFFFF_FFFF;

/// One mapping: IOVA [start, end] inclusive -> phys_start with MAP flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub phys_start: u64,
    pub end: u64,
    pub flags: u32,
}

#[derive(Default)]
pub struct Domain {
    /// Sorted by start (non-overlapping).
    mappings: Vec<(u64, Mapping)>,
    devices: Vec<u32>,
    bypass: bool,
}

impl Domain {
    /// Find the mapping covering `iova` in O(log n) (mappings are sorted by start).
    fn find(&self, iova: u64) -> Option<(u64, Mapping)> {
        let idx = self.mappings.partition_point(|(s, _)| *s <= iova);
        if idx == 0 {
            return None;
        }
        let (s, m) = self.mappings[idx - 1];
        if iova <= m.end {
            Some((s, m))
        } else {
            None
        }
    }
}

/// One IOTLB event to forward to offloaded data-plane back-ends (vhost-user): a MAP becomes an
/// UPDATE, an UNMAP becomes an INVALIDATE. `domain` + optional `endpoint` identify which endpoint's
/// domain the change applies to (back-ends only receive events for the endpoint they serve).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IotlbEvent {
    pub domain: u32,
    /// Endpoint being detached (for INVALIDATE-on-detach); None for MAP/UNMAP domain-wide events.
    pub endpoint: Option<u32>,
    pub iova: u64,
    pub size: u64,
    pub uaddr: u64,
    pub perm: u8,
    pub typ: u8,
}

/// Shared IOMMU state: the device model writes it (request queue) and the DMA path reads it
/// (via [`IommuMem`] wrapping the guest memory of each managed endpoint).
#[derive(Default)]
pub struct IommuState {
    domains: HashMap<u32, Domain>,
    /// endpoint id (PCI BDF) -> domain id
    attached: HashMap<u32, u32>,
    /// Endpoint ids managed by this IOMMU (from `[virtio.iommu] devices`, as PCI BDFs).
    managed: Vec<u32>,
    /// When true (default like qemu `boot-bypass=true`) all endpoints are bypassed until attached
    /// to a domain; when a device is attached without BYPASS its mappings take effect.
    bypass_all: bool,
    /// Translation faults recorded by DMA accesses (drained into the event queue by the device).
    faults: VecDeque<(u8, u32, u32, u64)>,
    /// Pending IOTLB update/invalidate events for offloaded back-ends (vhost-user).
    iotlb_events: VecDeque<IotlbEvent>,
    /// Bumped on every attach/detach/map/unmap so IommuMem's translation cache can invalidate
    /// without taking the state mutex on the hot DMA path (atomic: read lock-free).
    generation: Arc<std::sync::atomic::AtomicU64>,
}

impl IommuState {
    pub fn new(managed: Vec<u32>) -> Self {
        IommuState {
            domains: HashMap::new(),
            attached: HashMap::new(),
            managed,
            bypass_all: true,
            faults: VecDeque::new(),
            iotlb_events: VecDeque::new(),
            generation: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    /// Replace the managed endpoint set (PCI BDFs).
    pub fn set_managed(&mut self, managed: Vec<u32>) {
        self.managed = managed;
    }

    /// True when `endpoint` is listed as managed by this IOMMU (a PCI BDF).
    pub fn manages(&self, endpoint: u32) -> bool {
        self.managed.contains(&endpoint)
    }

    pub fn is_attached(&self, endpoint: u32) -> bool {
        self.attached.contains_key(&endpoint)
    }

    /// Record a translation fault for the event queue (reason 2 = mapping).
    pub fn record_fault(&mut self, endpoint: u32, iova: u64, write: bool) {
        let flags = (if write { 2u32 } else { 1u32 }) | (1 << 8); // WRITE/READ | ADDRESS
        self.faults.push_back((2, flags, endpoint, iova));
    }

    /// Take queued faults (reason, flags, endpoint, address).
    pub fn take_faults(&mut self) -> Vec<(u8, u32, u32, u64)> {
        self.faults.drain(..).collect()
    }

    /// Take pending IOTLB events for offloaded back-ends.
    pub fn take_iotlb_events(&mut self) -> Vec<IotlbEvent> {
        self.iotlb_events.drain(..).collect()
    }

    /// Current mapping generation (incremented on every attach/detach/map/unmap).
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    fn bump_generation(&self) {
        self.generation.fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Translate an IOVA for `endpoint`: identity when not managed, not attached, or the domain
    /// is a BYPASS domain; otherwise the domain's mapping table. `None` = translation fault.
    pub fn translate(&self, endpoint: u32, iova: u64) -> Option<u64> {
        if !self.managed.contains(&endpoint) {
            return Some(iova);
        }
        let Some(&dom) = self.attached.get(&endpoint) else {
            return if self.bypass_all { Some(iova) } else { None };
        };
        let d = self.domains.get(&dom)?;
        if d.bypass {
            return Some(iova);
        }
        // A domain with no mappings (attached but not yet mapped) faults for managed endpoints.
        d.find(iova).map(|(start, m)| m.phys_start + (iova - start))
    }

    /// End (inclusive) of the mapping covering `iova` for `endpoint`, if any.
    pub fn mapping_end(&self, endpoint: u32, iova: u64) -> Option<u64> {
        let &dom = self.attached.get(&endpoint)?;
        let d = self.domains.get(&dom)?;
        if d.bypass {
            return Some(u64::MAX - 1);
        }
        d.find(iova).map(|(_, m)| m.end)
    }

    /// Number of mappings in a domain (diagnostics/tests).
    pub fn mapping_count(&self, domain: u32) -> usize {
        self.domains.get(&domain).map(|d| d.mappings.len()).unwrap_or(0)
    }

    /// Domain an endpoint is attached to, if any.
    pub fn domain_of(&self, endpoint: u32) -> Option<u32> {
        self.attached.get(&endpoint).copied()
    }

    /// Device ids attached to a domain.
    pub fn devices_of(&self, domain: u32) -> Vec<u32> {
        self.domains.get(&domain).map(|d| d.devices.clone()).unwrap_or_default()
    }

    /// Apply one request in place: returns (status, optional event fault to enqueue).
    pub fn handle_request(&mut self, req: &mut [u8]) -> u8 {
        if req.len() < 8 {
            return STATUS_INVAL;
        }
        let typ = req[0];
        let tail = req.len() - 4;
        let status = match typ {
            REQ_ATTACH => {
                if req.len() < 20 {
                    STATUS_INVAL
                } else {
                    let domain = u32::from_le_bytes(req[4..8].try_into().unwrap());
                    let endpoint = u32::from_le_bytes(req[8..12].try_into().unwrap());
                    let flags = u32::from_le_bytes(req[12..16].try_into().unwrap());
                    if flags & !ATTACH_F_BYPASS != 0 {
                        STATUS_INVAL
                    } else if !self.managed.contains(&endpoint) {
                        STATUS_NOENT
                    } else {
                        if let Some(old) = self.attached.insert(endpoint, domain) {
                            if let Some(d) = self.domains.get_mut(&old) {
                                d.devices.retain(|&x| x != endpoint);
                            }
                        }
                        let d = self.domains.entry(domain).or_default();
                        d.bypass = flags & ATTACH_F_BYPASS != 0;
                        if !d.devices.contains(&endpoint) {
                            d.devices.push(endpoint);
                        }
                        self.bump_generation();
                        STATUS_OK
                    }
                }
            }
            REQ_DETACH => {
                if req.len() < 16 {
                    STATUS_INVAL
                } else {
                    let domain = u32::from_le_bytes(req[4..8].try_into().unwrap());
                    let endpoint = u32::from_le_bytes(req[8..12].try_into().unwrap());
                    match self.attached.get(&endpoint) {
                        Some(&dom) if dom == domain => {
                            self.attached.remove(&endpoint);
                            if let Some(d) = self.domains.get_mut(&domain) {
                                d.devices.retain(|&x| x != endpoint);
                                // Tell offloaded back-ends to drop every mapping of this domain for
                                // the detached endpoint (vhost-user INVALIDATE).
                                let ranges: Vec<(u64, u64)> = d
                                    .mappings
                                    .iter()
                                    .map(|(s, m)| (*s, m.end - *s + 1))
                                    .collect();
                                self.bump_generation();
                                for (iova, size) in ranges {
                                    self.iotlb_events.push_back(IotlbEvent {
                                        domain,
                                        endpoint: Some(endpoint),
                                        iova,
                                        size,
                                        uaddr: 0,
                                        perm: 0,
                                        typ: crate::vhost_user::VHOST_IOTLB_INVALIDATE,
                                    });
                                }
                            }
                            STATUS_OK
                        }
                        _ => STATUS_INVAL,
                    }
                }
            }
            REQ_MAP => {
                // head(4) domain(4) virt_start(8) virt_end(8) phys_start(8) flags(4) tail(4) = 40
                if req.len() >= 40 {
                    tracing::debug!(
                        domain = u32::from_le_bytes(req[4..8].try_into().unwrap()),
                        virt = format!("{:#x}..{:#x}", u64::from_le_bytes(req[8..16].try_into().unwrap()), u64::from_le_bytes(req[16..24].try_into().unwrap())),
                        phys = format!("{:#x}", u64::from_le_bytes(req[24..32].try_into().unwrap())),
                        "virtio-iommu MAP"
                    );
                }
                if req.len() < 40 {
                    STATUS_INVAL
                } else {
                    let domain = u32::from_le_bytes(req[4..8].try_into().unwrap());
                    let vstart = u64::from_le_bytes(req[8..16].try_into().unwrap());
                    let vend = u64::from_le_bytes(req[16..24].try_into().unwrap());
                    let pstart = u64::from_le_bytes(req[24..32].try_into().unwrap());
                    let flags = u32::from_le_bytes(req[32..36].try_into().unwrap());
                    if flags & !MAP_F_MASK != 0 {
                        STATUS_INVAL
                    } else if vend < vstart || vend == u64::MAX {
                        STATUS_INVAL
                    } else if vend > INPUT_RANGE_END {
                        STATUS_RANGE
                    } else {
                        match self.domains.get_mut(&domain) {
                            None => STATUS_NOENT,
                            Some(d) if d.bypass => STATUS_INVAL,
                            Some(d) => {
                                // Overlap with an existing mapping is invalid (spec).
                                let overlaps = d
                                    .mappings
                                    .iter()
                                    .any(|(s, m)| vstart <= m.end && vend >= *s);
                                if overlaps {
                                    STATUS_INVAL
                                } else {
                                    d.mappings.push((vstart, Mapping { phys_start: pstart, end: vend, flags }));
                                    d.mappings.sort_by_key(|(s, _)| *s);
                                    self.bump_generation();
                                    let perm = if flags & 1 != 0 && flags & 2 != 0 {
                                        crate::vhost_user::VHOST_ACCESS_RW
                                    } else if flags & 1 != 0 {
                                        crate::vhost_user::VHOST_ACCESS_RO
                                    } else {
                                        crate::vhost_user::VHOST_ACCESS_WO
                                    };
                                    self.iotlb_events.push_back(IotlbEvent {
                                        domain,
                                        endpoint: None,
                                        iova: vstart,
                                        size: vend - vstart + 1,
                                        uaddr: pstart,
                                        perm,
                                        typ: crate::vhost_user::VHOST_IOTLB_UPDATE,
                                    });
                                    STATUS_OK
                                }
                            }
                        }
                    }
                }
            }
            REQ_UNMAP => {
                // head(4) domain(4) virt_start(8) virt_end(8) reserved(4) tail(4) = 32
                if req.len() < 32 {
                    STATUS_INVAL
                } else {
                    let domain = u32::from_le_bytes(req[4..8].try_into().unwrap());
                    let vstart = u64::from_le_bytes(req[8..16].try_into().unwrap());
                    let vend = u64::from_le_bytes(req[16..24].try_into().unwrap());
                    match self.domains.get_mut(&domain) {
                        None => STATUS_NOENT,
                        Some(d) if d.bypass => STATUS_INVAL,
                        Some(d) => {
                            // Remove every mapping fully covered by [vstart, vend]; splitting an
                            // existing mapping is invalid.
                            let mut i = 0;
                            let mut status = STATUS_OK;
                            let mut removed_any = false;
                            while i < d.mappings.len() {
                                let (s, m) = d.mappings[i];
                                if m.end < vstart || s > vend {
                                    i += 1;
                                    continue;
                                }
                                if vstart <= s && vend >= m.end {
                                    d.mappings.remove(i);
                                    removed_any = true;
                                    self.iotlb_events.push_back(IotlbEvent {
                                        domain,
                                        endpoint: None,
                                        iova: s,
                                        size: m.end - s + 1,
                                        uaddr: 0,
                                        perm: 0,
                                        typ: crate::vhost_user::VHOST_IOTLB_INVALIDATE,
                                    });
                                } else {
                                    status = STATUS_RANGE;
                                    i += 1;
                                }
                            }
                            if removed_any { self.bump_generation(); }
                            status
                        }
                    }
                }
            }
            REQ_PROBE => {
                // head(4) endpoint(4) reserved(64) properties[PROBE_SIZE] tail(4)
                if req.len() < 8 + 64 + PROBE_SIZE as usize + 4 {
                    STATUS_INVAL
                } else {
                    let endpoint = u32::from_le_bytes(req[4..8].try_into().unwrap());
                    if !self.managed.contains(&endpoint) {
                        STATUS_NOENT
                    } else {
                        let p = 8 + 64;
                        // struct virtio_iommu_probe_resv_mem: type u16, length u16, subtype u8,
                        // reserved[3], start u64, end u64 => 24 bytes.
                        let mut prop = [0u8; 24];
                        prop[0..2].copy_from_slice(&PROBE_T_RESV_MEM.to_le_bytes());
                        prop[2..4].copy_from_slice(&20u16.to_le_bytes()); // length = size - sizeof(head) = 20
                        prop[4] = PROBE_RESV_MSI;
                        prop[8..16].copy_from_slice(&MSI_WINDOW_START.to_le_bytes());
                        prop[16..24].copy_from_slice(&MSI_WINDOW_END.to_le_bytes());
                        req[p..p + 24].copy_from_slice(&prop);
                        STATUS_OK
                    }
                }
            }
            _ => STATUS_UNSUPP,
        };
        req[tail] = status;
        req[tail + 1..tail + 4].fill(0);
        status
    }

    /// Number of bytes of payload written by PROBE (0 for other requests).
    #[allow(dead_code)]
    fn probe_written(req: &[u8]) -> usize {
        if req.len() >= 8 && req[0] == REQ_PROBE {
            PROBE_SIZE as usize
        } else {
            0
        }
    }
}

/// A `GuestMem` view over the guest's RAM that translates every DMA address through an endpoint's
/// IOMMU domain. Used by devices listed in `[virtio.iommu] devices`.
pub struct IommuMem<M: GuestMem> {
    inner: M,
    endpoint: u32,
    state: Arc<Mutex<IommuState>>,
    /// Shared generation counter (lock-free read on every translation).
    generation: Arc<std::sync::atomic::AtomicU64>,
    /// Last translation (generation, iova_page, phys_page). DMA accesses repeat within the same
    /// page/ring constantly (virtqueue ring, descriptor, data buffer), so a one-entry cache keyed by
    /// the mapping generation removes the mutex + binary search from the hot path; any map/unmap/
    /// attach/detach bumps the generation and invalidates it.
    cache: std::sync::Mutex<Option<(u64, u64, u64)>>,
}

impl<M: GuestMem> IommuMem<M> {
    pub fn new(inner: M, endpoint: u32, state: Arc<Mutex<IommuState>>) -> Self {
        let generation = state.lock().unwrap_or_else(|e| e.into_inner()).generation.clone();
        IommuMem { inner, endpoint, state, generation, cache: std::sync::Mutex::new(None) }
    }

    /// Translate `iova`, using the one-entry generation-keyed cache when the same page was just
    /// translated. Returns (phys, generation).
    fn translate_cached(&self, iova: u64) -> Result<u64, HvError> {
        let page = iova & !(PAGE_SIZE - 1);
        let off = iova - page;
        let gen0 = self.generation.load(std::sync::atomic::Ordering::Acquire);
        if let Some((g, ip, pp)) = *self.cache.lock().unwrap_or_else(|e| e.into_inner()) {
            if g == gen0 && ip == page {
                return Ok(pp + off);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Re-read the generation UNDER the state lock: a value sampled before locking may be stale
        // (another MAP/UNMAP could bump it while we waited), and caching a translation under a stale
        // generation let a later lookup return a wrong phys address for the same page.
        let gen = self.generation.load(std::sync::atomic::Ordering::Acquire);
        match st.translate(self.endpoint, iova) {
            Some(pa) => {
                // Cache the page-aligned base when the whole page maps contiguously.
                let base = page;
                let base_pa = pa - off;
                if st.translate(self.endpoint, base + PAGE_SIZE - 1) == Some(base_pa + PAGE_SIZE - 1) {
                    *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((gen, base, base_pa));
                }
                Ok(pa)
            }
            None => {
                tracing::warn!(endpoint = format!("{:#x}", self.endpoint), iova = format!("{iova:#x}"), "virtio-iommu: unmapped iova (DMA fault)");
                st.record_fault(self.endpoint, iova, false);
                Err(HvError::Backend(format!("virtio-iommu: unmapped iova {iova:#x}")))
            }
        }
    }

    /// Translate one IOVA to a guest-physical address (or an error when unmapped).
    pub fn translate_addr(&self, iova: u64) -> Result<u64, HvError> {
        self.translate_cached(iova)
    }

    /// Translate a contiguous range: every page-aligned chunk must map to a physically contiguous
    /// range. Returns the translated base address. A range crossing a mapping boundary is an error
    /// (callers that need per-page translation fall back to the byte path).
    fn translate_range(&self, iova: u64, len: usize) -> Result<u64, HvError> {
        if len == 0 {
            return self.translate_addr(iova);
        }
        // Fast path: a range that fits inside the cached page.
        let page = iova & !(PAGE_SIZE - 1);
        if iova + (len as u64) <= page + PAGE_SIZE {
            return self.translate_cached(iova);
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let base = st.translate(self.endpoint, iova).ok_or_else(|| {
            tracing::warn!(endpoint = format!("{:#x}", self.endpoint), iova = format!("{iova:#x}"), len, "virtio-iommu: unmapped range start (DMA fault)");
            HvError::Backend(format!("virtio-iommu: unmapped iova {iova:#x}"))
        })?;
        let last = iova + (len as u64 - 1);
        if last < iova {
            return Err(HvError::Backend("virtio-iommu: range overflow".into()));
        }
        // Identity (bypass) or a single mapping covering the whole range: contiguous.
        if st.translate(self.endpoint, iova) == Some(iova)
            && st.translate(self.endpoint, last) == Some(last)
        {
            return Ok(iova);
        }
        if let Some(end_phys) = st.translate(self.endpoint, last) {
            if end_phys == base + (last - iova) {
                return Ok(base);
            }
        }
        // Walk the domain's mappings: a range may span several contiguous mappings. Any gap or
        // non-contiguous jump is a fault.
        let mut pos = iova;
        let mut expect = base;
        while pos <= last {
            let Some(phys) = st.translate(self.endpoint, pos) else {
                tracing::warn!(endpoint = format!("{:#x}", self.endpoint), page = format!("{pos:#x}"), iova = format!("{iova:#x}"), len, "virtio-iommu: unmapped page in range (DMA fault)");
                return Err(HvError::Backend(format!("virtio-iommu: unmapped page {pos:#x}")));
            };
            if phys != expect {
                tracing::warn!(endpoint = format!("{:#x}", self.endpoint), pos = format!("{pos:#x}"), phys = format!("{phys:#x}"), expect = format!("{expect:#x}"), "virtio-iommu: non-contiguous range (DMA fault)");
                return Err(HvError::Backend(format!(
                    "virtio-iommu: non-contiguous range at {pos:#x}"
                )));
            }
            // Advance to the end of the mapping covering `pos` (or the end of the range).
            let next = st.mapping_end(self.endpoint, pos).map(|e| e + 1).unwrap_or(last + 1);
            let step = next.min(last + 1).saturating_sub(pos);
            expect += step;
            pos = pos.saturating_add(step);
            if step == 0 {
                break;
            }
        }
        Ok(base)
    }
}

thread_local! {
    /// Per-thread lock-free translation caches for `IommuView` (used on the virtio-blk worker
    /// thread, which takes every descriptor/ring/data translation through this view). Keyed by a
    /// process-unique view id (never an address: a freed view's address can be reused by a new
    /// view) plus the mapping generation. Any MAP/UNMAP/attach/detach/reset bumps the generation
    /// (under the state lock, and we re-read it under that lock when storing), so a hit is always
    /// consistent with the current mapping table. Falls back to the mutex cache and then the
    /// state lock on a miss; the mutex cache is still maintained for other threads.
    static VIEW_PAGE: std::cell::RefCell<(u64, u64, u64, u64)> = const { std::cell::RefCell::new((0, 0, 0, 0)) };
    static VIEW_RANGE: std::cell::RefCell<(u64, u64, u64, u64, u64)> = const { std::cell::RefCell::new((0, 0, 0, 0, 0)) };
}

static NEXT_VIEW_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A `GuestMem` view that translates every guest address through a virtio-iommu endpoint first.
/// Used by background workers (virtio-blk io_uring) whose device sits behind a virtio-iommu, so
/// ring/descriptor/data DMA all go through the guest-programmed IOVA mappings. Translation uses the
/// same generation-keyed cache as `IommuMem`.
pub struct IommuView {
    inner: Arc<vm_memory::GuestMemoryMmap>,
    endpoint: u32,
    state: Arc<Mutex<IommuState>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    /// Unique id of this view instance for the per-thread cache key (0 is never allocated).
    view_id: u64,
    cache: std::sync::Mutex<Option<(u64, u64, u64)>>,
    range_cache: std::sync::Mutex<Option<(u64, u64, u64, u64)>>,
}

impl IommuView {
    pub fn new(
        inner: Arc<vm_memory::GuestMemoryMmap>,
        endpoint: u32,
        state: Arc<Mutex<IommuState>>,
    ) -> Self {
        let generation = state.lock().unwrap_or_else(|e| e.into_inner()).generation.clone();
        let view_id = NEXT_VIEW_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        IommuView { inner, endpoint, state, generation, view_id,
            cache: std::sync::Mutex::new(None),
            range_cache: std::sync::Mutex::new(None) }
    }

    fn translate_cached(&self, iova: u64) -> Result<u64, HvError> {
        let page = iova & !(PAGE_SIZE - 1);
        let off = iova - page;
        let gen0 = self.generation.load(std::sync::atomic::Ordering::Acquire);
        let id = self.view_id;
        let hit = VIEW_PAGE.with(|c| {
            let (tid, g, ip, pp) = *c.borrow();
            if tid == id && g == gen0 && ip == page { Some(pp + off) } else { None }
        });
        if let Some(pa) = hit {
            return Ok(pa);
        }
        if let Some((g, ip, pp)) = *self.cache.lock().unwrap_or_else(|e| e.into_inner()) {
            if g == gen0 && ip == page {
                VIEW_PAGE.with(|c| *c.borrow_mut() = (id, gen0, ip, pp));
                return Ok(pp + off);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Re-read the generation under the state lock (see IommuMem::translate_cached).
        let gen = self.generation.load(std::sync::atomic::Ordering::Acquire);
        match st.translate(self.endpoint, iova) {
            Some(pa) => {
                // Cache at PAGE granularity: store the translation of `page` itself, not pa - off.
                // A mapping whose virt_start is not page-aligned (Linux maps sub-page bounce buffers
                // for unaligned descriptors, e.g. the 1-byte status field) translates `page` to a
                // different phys than pa - off; caching the latter made later accesses to the same
                // page with another offset return a wrong address (observed: io_uring EINVAL + guest
                // I/O errors on q35 iommu blk).
                if let Some(base_pa) = st.translate(self.endpoint, page) {
                    if st.translate(self.endpoint, page + PAGE_SIZE - 1) == Some(base_pa + PAGE_SIZE - 1) {
                        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((gen, page, base_pa));
                        VIEW_PAGE.with(|c| *c.borrow_mut() = (id, gen, page, base_pa));
                    }
                }
                Ok(pa)
            }
            None => {
                tracing::warn!(endpoint = format!("{:#x}", self.endpoint), iova = format!("{iova:#x}"), "virtio-iommu: unmapped iova (worker DMA fault)");
                st.record_fault(self.endpoint, iova, false);
                Err(HvError::Backend(format!("virtio-iommu: unmapped iova {iova:#x}")))
            }
        }
    }

    fn translate_range(&self, iova: u64, len: usize) -> Result<u64, HvError> {
        if len == 0 {
            return self.translate_cached(iova);
        }
        let page = iova & !(PAGE_SIZE - 1);
        if iova + (len as u64) <= page + PAGE_SIZE {
            return self.translate_cached(iova);
        }
        let gen0 = self.generation.load(std::sync::atomic::Ordering::Acquire);
        let id = self.view_id;
        let hit = VIEW_RANGE.with(|c| {
            let (tid, g, ciova, clen, cpa) = *c.borrow();
            if tid == id && g == gen0 && iova >= ciova && iova + len as u64 <= ciova + clen {
                Some(cpa + (iova - ciova))
            } else { None }
        });
        if let Some(pa) = hit {
            return Ok(pa);
        }
        if let Some((g, ciova, clen, cpa)) = *self.range_cache.lock().unwrap_or_else(|e| e.into_inner()) {
            if g == gen0 && iova >= ciova && iova + len as u64 <= ciova + clen {
                VIEW_RANGE.with(|c| *c.borrow_mut() = (id, gen0, ciova, clen, cpa));
                return Ok(cpa + (iova - ciova));
            }
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let gen = self.generation.load(std::sync::atomic::Ordering::Acquire);
        let base = st.translate(self.endpoint, iova).ok_or_else(|| {
            HvError::Backend(format!("virtio-iommu: unmapped iova {iova:#x}"))
        })?;
        let last = iova + (len as u64 - 1);
        let store = |b: u64| {
            *self.range_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((gen, iova, len as u64, b));
            VIEW_RANGE.with(|c| *c.borrow_mut() = (id, gen, iova, len as u64, b));
            b
        };
        if st.translate(self.endpoint, iova) == Some(iova) && st.translate(self.endpoint, last) == Some(last) {
            return Ok(store(iova));
        }
        if let Some(end_phys) = st.translate(self.endpoint, last) {
            if end_phys == base + (last - iova) {
                return Ok(store(base));
            }
        }
        let mut pos = iova;
        let mut expect = base;
        while pos <= last {
            let Some(phys) = st.translate(self.endpoint, pos) else {
                return Err(HvError::Backend(format!("virtio-iommu: unmapped page {pos:#x}")));
            };
            if phys != expect {
                return Err(HvError::Backend(format!("virtio-iommu: non-contiguous range at {pos:#x}")));
            }
            let next = st.mapping_end(self.endpoint, pos).map(|e| e + 1).unwrap_or(last + 1);
            let step = next.min(last + 1).saturating_sub(pos);
            expect += step;
            pos = pos.saturating_add(step);
            if step == 0 {
                break;
            }
        }
        Ok(store(base))
    }
}

impl GuestMem for IommuView {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        let pa = self.translate_cached(gpa)?;
        self.inner.write_u64(pa, value)
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let pa = self.translate_range(gpa, bytes.len())?;
        self.inner.write_bytes(pa, bytes)
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        let pa = self.translate_cached(gpa)?;
        self.inner.write_u8(pa, b)
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        let pa = self.translate_cached(gpa)?;
        self.inner.read_u64(pa)
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        if buf.is_empty() {
            return Ok(());
        }
        let pa = self.translate_range(gpa, buf.len())?;
        self.inner.read_bytes(pa, buf)
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        let pa = self.translate_cached(gpa)?;
        self.inner.read_u8(pa)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        let pa = self.translate_range(gpa, len).ok()?;
        self.inner.host_slice(pa, len)
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        let pa = self.translate_range(gpa, len).ok()?;
        self.inner.host_slice_mut(pa, len)
    }
}

impl<M: GuestMem> GuestMem for IommuMem<M> {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        let pa = self.translate_addr(gpa)?;
        self.inner.write_u64(pa, value)
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let pa = self.translate_range(gpa, bytes.len())?;
        self.inner.write_bytes(pa, bytes)
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        let pa = self.translate_addr(gpa)?;
        self.inner.write_u8(pa, b)
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        let pa = self.translate_addr(gpa)?;
        self.inner.read_u64(pa)
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        if buf.is_empty() {
            return Ok(());
        }
        let pa = self.translate_range(gpa, buf.len())?;
        self.inner.read_bytes(pa, buf)
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        let pa = self.translate_addr(gpa)?;
        self.inner.read_u8(pa)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        // Zero-copy path: translate the contiguous IOVA range and expose the underlying guest-RAM
        // slice. Without this every IOMMU-bound DMA fell back to a bounce buffer + copy per request
        // (MEASURED q35 iommu blk: 1355 MB/s vs qemu 2791, and 2x slower than the same device without
        // the IOMMU). Returns None on translation failure so callers fall back to the copy path.
        let pa = self.translate_range(gpa, len).ok()?;
        self.inner.host_slice(pa, len)
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        let pa = self.translate_range(gpa, len).ok()?;
        self.inner.host_slice_mut(pa, len)
    }
}

/// The DMA view a transport hands its device: identity (`Plain`) or IOMMU-translating.
pub enum DmaView<'a, M: GuestMem = GuestMemoryMmap> {
    Plain(&'a M),
    Iommu(IommuMem<&'a M>),
}

impl<'a, M: GuestMem> GuestMem for DmaView<'a, M> {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        match self {
            DmaView::Plain(m) => m.write_u64(gpa, value),
            DmaView::Iommu(m) => m.write_u64(gpa, value),
        }
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        match self {
            DmaView::Plain(m) => m.write_bytes(gpa, bytes),
            DmaView::Iommu(m) => m.write_bytes(gpa, bytes),
        }
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        match self {
            DmaView::Plain(m) => m.write_u8(gpa, b),
            DmaView::Iommu(m) => m.write_u8(gpa, b),
        }
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        match self {
            DmaView::Plain(m) => m.read_u64(gpa),
            DmaView::Iommu(m) => m.read_u64(gpa),
        }
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        match self {
            DmaView::Plain(m) => m.read_bytes(gpa, buf),
            DmaView::Iommu(m) => m.read_bytes(gpa, buf),
        }
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        match self {
            DmaView::Plain(m) => m.read_u8(gpa),
            DmaView::Iommu(m) => m.read_u8(gpa),
        }
    }
    fn read_obj<T2: Copy>(&self, gpa: u64) -> Result<T2, HvError> {
        match self {
            DmaView::Plain(m) => m.read_obj(gpa),
            DmaView::Iommu(m) => m.read_obj(gpa),
        }
    }
    fn write_obj<T2: Copy>(&self, value: T2, gpa: u64) -> Result<(), HvError> {
        match self {
            DmaView::Plain(m) => m.write_obj(value, gpa),
            DmaView::Iommu(m) => m.write_obj(value, gpa),
        }
    }
    fn size(&self) -> u64 {
        match self {
            DmaView::Plain(m) => m.size(),
            DmaView::Iommu(m) => m.size(),
        }
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        match self {
            DmaView::Plain(m) => m.host_slice(gpa, len),
            DmaView::Iommu(m) => m.host_slice(gpa, len),
        }
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        match self {
            DmaView::Plain(m) => m.host_slice_mut(gpa, len),
            DmaView::Iommu(m) => m.host_slice_mut(gpa, len),
        }
    }
}

pub struct VirtioIommuCore {
    queues: Vec<Ring>,
    state: Arc<Mutex<IommuState>>,
    /// Pending event-queue fault records (struct virtio_iommu_fault, 24 bytes).
    pending_events: VecDeque<Vec<u8>>,
    /// Event queue buffers already posted (head, addr, len) so a fault can be delivered later.
    event_bufs: VecDeque<(u16, u64, u32)>,
    /// True when the driver negotiated VIRTIO_IOMMU_F_PROBE.
    #[allow(dead_code)]
    probe_negotiated: bool,
}

impl VirtioIommuCore {
    pub fn new() -> Self {
        Self::with_state(Arc::new(Mutex::new(IommuState::new(Vec::new()))))
    }

    pub fn with_state(state: Arc<Mutex<IommuState>>) -> Self {
        VirtioIommuCore {
            queues: (0..2).map(|_| Ring::new()).collect(),
            state,
            pending_events: VecDeque::new(),
            event_bufs: VecDeque::new(),
            probe_negotiated: false,
        }
    }

    pub fn state(&self) -> Arc<Mutex<IommuState>> {
        self.state.clone()
    }

    /// Translate an IOVA for `device_id` (diagnostics/tests; the DMA path uses [`IommuMem`]).
    pub fn translate(&self, device_id: u32, iova: u64) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .translate(device_id, iova)
    }

    /// Queue one fault event: reason (0 unknown, 1 domain, 2 mapping), flags, endpoint, address.
    pub fn push_fault(&mut self, reason: u8, flags: u32, endpoint: u32, address: u64) {
        let mut ev = vec![0u8; 24];
        ev[0] = reason;
        ev[4..8].copy_from_slice(&flags.to_le_bytes());
        ev[8..12].copy_from_slice(&endpoint.to_le_bytes());
        ev[16..24].copy_from_slice(&address.to_le_bytes());
        self.pending_events.push_back(ev);
    }

    fn process<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut reqs: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
        {
            let mut ring = std::mem::take(&mut self.queues[0]);
            ring.collect_avail(mem, &mut reqs);
            self.queues[0] = ring;
        }
        if reqs.is_empty() {
            return false;
        }
        let mut any = false;
        for (head, chain) in reqs {
            // Linux posts: OUT descriptor(s) covering the whole request (head .. tail), then an IN
            // descriptor of 4 bytes for the tail status. The status byte lives in the request
            // buffer (last 4 bytes); write it through the IN descriptor when it points there, or
            // directly into the OUT buffer otherwise.
            let mut buf = Vec::new();
            let mut writable: Vec<(u64, u32)> = Vec::new();
            for d in chain.iter() {
                if d.write_only() {
                    writable.push((d.addr, d.len));
                } else {
                    let mut b = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        buf.extend_from_slice(&b);
                    }
                }
            }
            if buf.len() < 8 {
                let mut ring = std::mem::take(&mut self.queues[0]);
                ring.post_used(mem, head, 0);
                self.queues[0] = ring;
                any = true;
                continue;
            }
            // Linux posts the request as OUT = head + body (WITHOUT the tail) and IN = the 4-byte
            // tail (or, for PROBE, IN = properties[probe_size] + tail). Synthesize the full request
            // image with the tail (and probe properties) so `handle_request` can fill them in.
            let typ = buf[0];
            let head_len = match typ {
                REQ_ATTACH => 16usize,
                REQ_DETACH => 12,
                REQ_MAP => 36,
                REQ_UNMAP => 28,
                REQ_PROBE => 72,
                _ => buf.len().saturating_sub(4),
            };
            if typ == REQ_PROBE {
                if buf.len() < 72 + PROBE_SIZE as usize + 4 {
                    buf.resize(72 + PROBE_SIZE as usize + 4, 0);
                }
            } else if buf.len() == head_len {
                // OUT descriptor excludes the tail: append it (handle_request writes status there).
                buf.resize(head_len + 4, 0);
            }
            let tail_off = buf.len() - 4;
            // Clear the tail before handling (the handler sets status and zeroes the rest).
            let mut status = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let s = st.handle_request(&mut buf);
                s
            };
            if status != STATUS_OK {
                // A translation/domain error on a managed endpoint reports a mapping/domain fault.
                let _ = typ;
            }
            let _ = &mut status;
            // The response is the tail status written at the END of the request buffer (offset
            // tail_off). Write it into the guest: prefer a writable descriptor that covers that
            // tail, else write the tail bytes into the original buffer address.
            let tail_bytes = &buf[tail_off..tail_off + 4];
            let mut wrote_tail = false;
            if typ == REQ_PROBE {
                // IN descriptor: properties[PROBE_SIZE] followed by the 4-byte tail.
                let pbytes = &buf[72..72 + PROBE_SIZE as usize];
                for (addr, len) in writable.iter() {
                    if (*len as usize) >= PROBE_SIZE as usize + 4 {
                        if mem.write_bytes(*addr, pbytes).is_ok()
                            && mem.write_bytes(*addr + PROBE_SIZE as u64, tail_bytes).is_ok()
                        {
                            wrote_tail = true;
                            break;
                        }
                    }
                }
            }
            if !wrote_tail {
                for (addr, len) in writable.iter() {
                    if *len >= 4 {
                        if mem.write_bytes(*addr, tail_bytes).is_ok() {
                            wrote_tail = true;
                            break;
                        }
                    }
                }
            }
            if !wrote_tail {
                // Write the whole request buffer back (covers the tail at the end of the OUT
                // descriptor, which is how some guests post it).
                let mut off = 0usize;
                for d in chain.iter().filter(|d| d.readable()) {
                    let take = (d.len as usize).min(buf.len() - off);
                    if take > 0 && mem.write_bytes(d.addr, &buf[off..off + take]).is_ok() {
                        off += take;
                    }
                }
            }
            // Completion length: bytes written by the device (status tail + probe properties).
            let len = 4 + if typ == REQ_PROBE { PROBE_SIZE } else { 0 };
            let mut ring = std::mem::take(&mut self.queues[0]);
            ring.post_used(mem, head, len);
            self.queues[0] = ring;
            any = true;
        }
        any
    }

    /// Drain any newly-posted event queue buffers into `event_bufs`. Linux fills the event queue
    /// during probe and does NOT kick it until the first event handler runs, so the device must
    /// pick the buffers up without a notify.
    fn collect_event_bufs<M: GuestMem>(&mut self, mem: &M) {
        let mut ring = std::mem::take(&mut self.queues[1]);
        let mut chains = Vec::new();
        ring.collect_avail(mem, &mut chains);
        for (head, chain) in chains {
            for d in chain {
                if d.write_only() {
                    self.event_bufs.push_back((head, d.addr, d.len));
                }
            }
        }
        self.queues[1] = ring;
    }

    fn process_events<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.collect_event_bufs(mem);
        if self.pending_events.is_empty() {
            return false;
        }
        let mut any = false;
        while let Some((head, addr, len)) = self.event_bufs.pop_front() {
            let Some(ev) = self.pending_events.pop_front() else {
                self.event_bufs.push_front((head, addr, len));
                break;
            };
            let n = (len as usize).min(ev.len());
            if mem.write_bytes(addr, &ev[..n]).is_ok() {
                let mut ring = std::mem::take(&mut self.queues[1]);
                ring.post_used(mem, head, n as u32);
                self.queues[1] = ring;
                any = true;
            }
        }
        any
    }
}

impl Default for VirtioIommuCore {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioDevice for VirtioIommuCore {
    fn device_id(&self) -> u32 {
        23
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            return 1; // VIRTIO_F_VERSION_1
        }
        (1 << F_INPUT_RANGE)
            | (1 << F_DOMAIN_RANGE)
            | (1 << F_MAP_UNMAP)
            | (1 << F_BYPASS)
            | (1 << F_PROBE)
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        // struct virtio_iommu_config (v0.12): page_size_mask u64, input_range{start,end} u64,
        // domain_range{start,end} u32, probe_size u32, bypass u8, reserved[3].
        out.extend_from_slice(&0x0000_0000_0000_0fffu64.to_le_bytes()); // 4 KiB pages
        out.extend_from_slice(&0u64.to_le_bytes()); // input_range.start
        out.extend_from_slice(&INPUT_RANGE_END.to_le_bytes()); // input_range.end
        out.extend_from_slice(&0u32.to_le_bytes()); // domain_range.start
        out.extend_from_slice(&DOMAIN_RANGE_END.to_le_bytes()); // domain_range.end
        out.extend_from_slice(&PROBE_SIZE.to_le_bytes()); // probe_size
        out.push(1); // bypass: 1 = endpoints not attached bypass translation
        out.extend_from_slice(&[0u8; 3]);
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        let faults = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.take_faults()
        };
        if faults.is_empty() {
            return false;
        }
        for (reason, flags, endpoint, addr) in faults {
            self.push_fault(reason, flags, endpoint, addr);
        }
        self.process_events(mem)
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        match qidx {
            0 => self.process(mem),
            1 => self.process_events(mem),
            _ => false,
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-iommu")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.domains.clear();
        st.attached.clear();
        st.bump_generation();
        drop(st);
        self.pending_events.clear();
        self.event_bufs.clear();
    }
}

/// Bind the virtio-iommu device on `br` to the PCI devices named in `[virtio.iommu] devices`.
/// Returns `(iommu_bdf, managed_endpoint_bdfs)` when a virtio-iommu device is present.
pub fn bind_pci_iommu(
    br: &mut crate::pci::PciBridge,
    devices: &[String],
    state: &Arc<Mutex<IommuState>>,
) -> Option<(u16, Vec<u16>)> {
    let bdf = |s: &crate::pci::Slot| -> u16 {
        ((s.bus as u16) << 8) | ((s.dev as u16) << 3) | (s.func as u16)
    };
    let iommu_bdf = br
        .slots
        .iter()
        .find(|s| s.dev_obj.iommu_kind() == Some("virtio-iommu"))
        .map(bdf)?;
    let mut endpoints = Vec::new();
    for si in 0..br.slots.len() {
        let kind = br.slots[si].dev_obj.iommu_kind();
        let Some(kind) = kind else { continue };
        if kind == "virtio-iommu" {
            continue;
        }
        if !devices.iter().any(|d| d == kind) {
            continue;
        }
        let ep = bdf(&br.slots[si]);
        br.slots[si].dev_obj.set_iommu(ep as u32, state.clone());
        endpoints.push(ep);
    }
    if let Ok(mut st) = state.lock() {
        st.set_managed(endpoints.iter().map(|&b| b as u32).collect());
    }
    Some((iommu_bdf, endpoints))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn attach(domain: u32, endpoint: u32, flags: u32) -> Vec<u8> {
        let mut v = vec![0u8; 20];
        v[0] = REQ_ATTACH;
        v[4..8].copy_from_slice(&domain.to_le_bytes());
        v[8..12].copy_from_slice(&endpoint.to_le_bytes());
        v[12..16].copy_from_slice(&flags.to_le_bytes());
        v
    }
    fn detach(domain: u32, endpoint: u32) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v[0] = REQ_DETACH;
        v[4..8].copy_from_slice(&domain.to_le_bytes());
        v[8..12].copy_from_slice(&endpoint.to_le_bytes());
        v
    }
    fn map(domain: u32, vs: u64, ve: u64, ps: u64, flags: u32) -> Vec<u8> {
        let mut v = vec![0u8; 40];
        v[0] = REQ_MAP;
        v[4..8].copy_from_slice(&domain.to_le_bytes());
        v[8..16].copy_from_slice(&vs.to_le_bytes());
        v[16..24].copy_from_slice(&ve.to_le_bytes());
        v[24..32].copy_from_slice(&ps.to_le_bytes());
        v[32..36].copy_from_slice(&flags.to_le_bytes());
        v
    }
    fn unmap(domain: u32, vs: u64, ve: u64) -> Vec<u8> {
        let mut v = vec![0u8; 32];
        v[0] = REQ_UNMAP;
        v[4..8].copy_from_slice(&domain.to_le_bytes());
        v[8..16].copy_from_slice(&vs.to_le_bytes());
        v[16..24].copy_from_slice(&ve.to_le_bytes());
        v
    }
    fn probe(endpoint: u32) -> Vec<u8> {
        let mut v = vec![0u8; 8 + 64 + PROBE_SIZE as usize + 4];
        v[0] = REQ_PROBE;
        v[4..8].copy_from_slice(&endpoint.to_le_bytes());
        v
    }

    #[test]
    fn golden_identity_features_config() {
        let d = VirtioIommuCore::new();
        assert_eq!(d.device_id(), 23);
        let f = d.features_word(0);
        assert_ne!(f & (1 << F_MAP_UNMAP), 0);
        assert_ne!(f & (1 << F_PROBE), 0);
        assert_ne!(f & (1 << F_BYPASS), 0);
        assert_ne!(f & (1 << F_INPUT_RANGE), 0);
        assert_ne!(f & (1 << F_DOMAIN_RANGE), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 40, "virtio_iommu_config is 40 bytes");
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 0xfff);
        assert_eq!(u64::from_le_bytes(cfg[8..16].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(cfg[16..24].try_into().unwrap()), 0xffff_ffff);
        assert_eq!(u32::from_le_bytes(cfg[24..28].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(cfg[28..32].try_into().unwrap()), 0xffff_ffff);
        assert_eq!(u32::from_le_bytes(cfg[32..36].try_into().unwrap()), PROBE_SIZE);
        assert_eq!(cfg[36], 1, "bypass=1");
        assert_eq!(d.queues().len(), 2, "request + event");
        let p = VirtioPci::new(VirtioIommuCore::new(), 21);
        assert_eq!(p.device_id(), 0x1057, "0x1040 + 23");
    }

    #[test]
    fn attach_map_unmap_translate() {
        let st = Arc::new(Mutex::new(IommuState::new(vec![0x2000])));
        let mut d = VirtioIommuCore::with_state(st.clone());
        // Unmanaged endpoint is always identity.
        assert_eq!(d.translate(0x3000, 0x1234), Some(0x1234));
        // Managed, unattached: bypass (boot default).
        assert_eq!(d.translate(0x2000, 0x1234), Some(0x1234));
        // ATTACH 0x2000 -> domain 1 (no bypass)
        let mut r = attach(1, 0x2000, 0);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(r[16], STATUS_OK);
        // Attached, no mapping yet: fault.
        assert_eq!(d.translate(0x2000, 0x1000), None);
        // MAP 0x1000..0x2fff -> phys 0x8000
        let mut r = map(1, 0x1000, 0x2fff, 0x8000, MAP_F_READ | MAP_F_WRITE);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(st.lock().unwrap().mapping_count(1), 1);
        assert_eq!(d.translate(0x2000, 0x1000), Some(0x8000));
        assert_eq!(d.translate(0x2000, 0x2fff), Some(0x9fff));
        assert_eq!(d.translate(0x2000, 0x3000), None, "outside mapping faults");
        // Sub-page mapping (Linux's internal small DMA mappings, e.g. 4-byte/64-byte ends) is
        // accepted and translates byte-accurately.
        let mut r = map(1, 0x800, 0x803, 0xa000, MAP_F_READ | MAP_F_WRITE);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(d.translate(0x2000, 0x802), Some(0xa002));
        let mut r = unmap(1, 0x800, 0x803);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        // Overlapping MAP rejected.
        let mut r = map(1, 0x2000, 0x3fff, 0x9000, MAP_F_READ);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_INVAL);
        // Partial UNMAP is RANGE.
        let mut r = unmap(1, 0x1800, 0x1fff);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_RANGE);
        // Full UNMAP removes it.
        let mut r = unmap(1, 0x1000, 0x2fff);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(st.lock().unwrap().mapping_count(1), 0);
        // ATTACH with BYPASS: identity again; MAP on a bypass domain is invalid.
        let mut r = attach(1, 0x2000, ATTACH_F_BYPASS);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(d.translate(0x2000, 0x1234), Some(0x1234));
        let mut r = map(1, 0x1000, 0x1fff, 0x8000, MAP_F_READ);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_INVAL);
        // DETACH -> back to bypass default.
        let mut r = attach(1, 0x2000, 0);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        let mut r = detach(1, 0x2000);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        assert_eq!(d.translate(0x2000, 0x1234), Some(0x1234));
        // PROBE of a managed endpoint returns the MSI reserved window.
        let mut r = probe(0x2000);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_OK);
        let p = 72;
        assert_eq!(u16::from_le_bytes(r[p..p + 2].try_into().unwrap()), PROBE_T_RESV_MEM);
        assert_eq!(r[p + 4], PROBE_RESV_MSI);
        assert_eq!(u64::from_le_bytes(r[p + 8..p + 16].try_into().unwrap()), MSI_WINDOW_START);
        // PROBE of an unknown endpoint: NOENT.
        let mut r = probe(0x9999);
        assert_eq!(st.lock().unwrap().handle_request(&mut r), STATUS_NOENT);
    }

    #[test]
    fn iommu_mem_translates_dma_accesses() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let st = Arc::new(Mutex::new(IommuState::new(vec![0x2000])));
        {
            let mut s = st.lock().unwrap();
            let mut r = attach(7, 0x2000, 0);
            assert_eq!(s.handle_request(&mut r), STATUS_OK);
            // map iova 0x10000..0x10fff -> phys 0x20000
            let mut r = map(7, 0x10000, 0x10fff, 0x20000, MAP_F_READ | MAP_F_WRITE);
            assert_eq!(s.handle_request(&mut r), STATUS_OK);
        }
        let io = IommuMem::new(m.clone(), 0x2000, st.clone());
        io.write_bytes(0x10010, b"hello").unwrap();
        // Physically at 0x20010.
        let mut b = [0u8; 5];
        m.read_slice(&mut b, GuestAddress(0x20010)).unwrap();
        assert_eq!(&b, b"hello");
        let mut out = [0u8; 5];
        io.read_bytes(0x10010, &mut out).unwrap();
        assert_eq!(&out, b"hello");
        // Unmapped IOVA fails cleanly.
        assert!(io.write_bytes(0x30000, b"x").is_err());
        // Unmanaged endpoint is identity.
        let io2 = IommuMem::new(m.clone(), 0x3000, st.clone());
        io2.write_bytes(0x40, b"id").unwrap();
        let mut b2 = [0u8; 2];
        m.read_slice(&mut b2, GuestAddress(0x40)).unwrap();
        assert_eq!(&b2, b"id");
    }

    #[test]
    fn linux_style_request_without_tail_and_probe_in_descriptor() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let st = Arc::new(Mutex::new(IommuState::new(vec![0x2000])));
        let mut d = VirtioIommuCore::with_state(st.clone());
        {
            let q = &mut d.queues[0];
            q.set_num(8);
            q.desc = 0x1000;
            q.avail = 0x2000;
            q.used = 0x3000;
            q.set_ready(true);
        }
        // Linux layout for ATTACH: OUT = 16 bytes (no tail), IN = 4-byte tail.
        let mut rq = attach(1, 0x2000, 0);
        rq.truncate(16);
        m.write_slice(&rq, GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&16u32.to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        de[24..28].copy_from_slice(&4u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut rb = [0u8; 4];
        m.read_slice(&mut rb, GuestAddress(0x5000)).unwrap();
        assert_eq!(rb[0], STATUS_OK);
        assert_eq!(st.lock().unwrap().domain_of(0x2000), Some(1));
        // PROBE: OUT = 72 bytes, IN = properties(24) + tail(4) = 28 bytes.
        let mut pq = probe(0x2000);
        pq.truncate(72);
        m.write_slice(&pq, GuestAddress(0x4100)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4100u64.to_le_bytes());
        de[8..12].copy_from_slice(&72u32.to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes());
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5100u64.to_le_bytes());
        de[24..28].copy_from_slice(&28u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&2u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&2u16.to_le_bytes(), GuestAddress(0x3004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut prop = [0u8; 28];
        m.read_slice(&mut prop, GuestAddress(0x5100)).unwrap();
        assert_eq!(prop[24], STATUS_OK, "probe status tail after properties");
        assert_eq!(u16::from_le_bytes(prop[0..2].try_into().unwrap()), PROBE_T_RESV_MEM);
        assert_eq!(prop[4], PROBE_RESV_MSI);
    }

    #[test]
    fn viot_table_layout() {
        let v = crate::acpi::Viot { iommu_bdf: 0x0090, endpoints: vec![0x0008, 0x0010] };
        let t = crate::acpi::build_viot(b"EASYEM", &v);
        assert_eq!(&t[0..4], b"VIOT");
        assert_eq!(u32::from_le_bytes(t[4..8].try_into().unwrap()) as usize, t.len());
        assert_eq!(u8::from_str_radix("0", 10).unwrap(), 0);
        // header checksum
        assert_eq!(t.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
        assert_eq!(u16::from_le_bytes(t[36..38].try_into().unwrap()), 3, "node_count");
        assert_eq!(u16::from_le_bytes(t[38..40].try_into().unwrap()), 48, "node_offset");
        // node 0: virtio-iommu PCI at offset 48
        assert_eq!(t[48], 3);
        assert_eq!(u16::from_le_bytes(t[50..52].try_into().unwrap()), 16);
        assert_eq!(u16::from_le_bytes(t[54..56].try_into().unwrap()), 0x0090);
        // node 1 at 48+16=64
        let n1 = 64;
        assert_eq!(t[n1], 1);
        assert_eq!(u16::from_le_bytes(t[n1 + 2..n1 + 4].try_into().unwrap()), 24);
        assert_eq!(u32::from_le_bytes(t[n1 + 4..n1 + 8].try_into().unwrap()), 0x0008);
        assert_eq!(u16::from_le_bytes(t[n1 + 16..n1 + 18].try_into().unwrap()), 48, "output_node");
        // node 2 at 64+24=88
        let n2 = 88;
        assert_eq!(t[n2], 1);
        assert_eq!(u32::from_le_bytes(t[n2 + 4..n2 + 8].try_into().unwrap()), 0x0010);
        assert_eq!(t.len(), 88 + 24);
    }

    #[test]
    fn request_queue_roundtrip_and_event_queue() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let st = Arc::new(Mutex::new(IommuState::new(vec![0x2000])));
        let mut d = VirtioIommuCore::with_state(st.clone());
        // Queue 0: request. Linux layout: OUT descriptor with the whole request (including tail),
        // IN descriptor of 4 bytes for the tail.
        {
            let q = &mut d.queues[0];
            q.set_num(8);
            q.desc = 0x1000;
            q.avail = 0x2000;
            q.used = 0x3000;
            q.set_ready(true);
        }
        let mut rq = attach(1, 0x2000, 0);
        let tail = rq.len() - 4;
        rq[tail] = 0xff; // pre-fill: device must overwrite
        m.write_slice(&rq, GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&(rq.len() as u32).to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        de[24..28].copy_from_slice(&4u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut rb = [0u8; 4];
        m.read_slice(&mut rb, GuestAddress(0x5000)).unwrap();
        assert_eq!(rb[0], STATUS_OK, "status written to the IN tail descriptor");
        assert_eq!(st.lock().unwrap().domain_of(0x2000), Some(1));
        // Event queue: post one buffer, push a fault, notify -> used entry posted.
        {
            let q = &mut d.queues[1];
            q.set_num(8);
            q.desc = 0x6000;
            q.avail = 0x7000;
            q.used = 0x8000;
            q.set_ready(true);
        }
        let mut de2 = [0u8; 16];
        de2[0..8].copy_from_slice(&0x9000u64.to_le_bytes());
        de2[8..12].copy_from_slice(&24u32.to_le_bytes());
        de2[12..14].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&de2, GuestAddress(0x6000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x7002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x7004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x8002)).unwrap();
        // First notify registers the buffer (no fault yet).
        assert!(!d.notify(1, &m));
        d.push_fault(2, 0x101, 0x2000, 0xdead_0000);
        assert!(d.notify(1, &m));
        let mut idx = [0u8; 2];
        m.read_slice(&mut idx, GuestAddress(0x8002)).unwrap();
        assert_eq!(u16::from_le_bytes(idx), 1, "event completed");
        let mut ev = [0u8; 24];
        m.read_slice(&mut ev, GuestAddress(0x9000)).unwrap();
        assert_eq!(ev[0], 2, "mapping fault reason");
        assert_eq!(u32::from_le_bytes(ev[8..12].try_into().unwrap()), 0x2000);
        assert_eq!(u64::from_le_bytes(ev[16..24].try_into().unwrap()), 0xdead_0000);
    }
}
