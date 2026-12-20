//! virtio-iommu (device id 23): DMA address-space management.
//!
//! Queues: 0 = request, 1 = event. Config:
//! `struct virtio_iommu_config { u64 page_size_mask; u32 input_range_start; u32 input_range_end;
//! u32 domain_range_start; u32 domain_range_end; u32 probe_size; }` (28 bytes).
//! Features: VIRTIO_IOMMU_F_INPUT_RANGE (0), VIRTIO_IOMMU_F_DOMAIN_RANGE (1),
//! VIRTIO_IOMMU_F_MAP_UNMAP (2), VIRTIO_IOMMU_F_PROBE (3), VIRTIO_IOMMU_F_BYPASS (4) +
//! VIRTIO_F_VERSION_1. We advertise MAP_UNMAP + PROBE + BYPASS + DOMAIN_RANGE; no
//! VIRTIO_IOMMU_F_MMIO / VIRTIO_IOMMU_F_TOPOLOGY / VIRTIO_IOMMU_F_PAGE_TABLE (identity bypass only).
//!
//! Request format (virtio-iommu spec §5.3): u8 type, u8 reserved, u16 reserved, u32 len (total
//! request length, 16-byte aligned), followed by the type-specific payload. Response: u8 type
//! (VIRTIO_IOMMU_REQ_*), u8 status, u16 reserved, u32 len, payload.
//! Implemented: PROBE (returns property list: BYPASS or domain range), ATTACH, DETACH, MAP, UNMAP.
//! The translation table is per-domain: `(iova) -> (phys, size, flags)`; devices attached to a domain
//! translate through `translate(domain, iova)`. Devices not attached to a domain use the identity
//! map (BYPASS). This first cut exposes the table and the bypass mapping; per-device DMA wrapping
//! is a follow-up (the machine can call `translate` from a `GuestMem` wrapper).

use std::collections::HashMap;

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;
use vm_memory::GuestMemoryMmap;

const F_INPUT_RANGE: u32 = 0;
const F_DOMAIN_RANGE: u32 = 1;
const F_MAP_UNMAP: u32 = 2;
const F_PROBE: u32 = 3;
const F_BYPASS: u32 = 4;

const REQ_PROBE: u8 = 1;
const REQ_ATTACH: u8 = 2;
const REQ_DETACH: u8 = 3;
const REQ_MAP: u8 = 4;
const REQ_UNMAP: u8 = 5;

const STATUS_OK: u8 = 0;
const STATUS_INVALID: u8 = 1;
const STATUS_UNSUPPORTED: u8 = 2;

const PROBE_P_BYPASS: u8 = 1;

/// One mapping: iova -> phys, size, read/write flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub phys: u64,
    pub size: u64,
    pub flags: u32,
}

#[derive(Default)]
struct Domain {
    mappings: Vec<(u64, Mapping)>,
    devices: Vec<u32>,
}

pub struct VirtioIommuCore {
    queues: Vec<Ring>,
    domains: HashMap<u32, Domain>,
    /// device id (PCI BDF or mmio slot) -> domain id
    attached: HashMap<u32, u32>,
    input_range: (u32, u32),
    domain_range: (u32, u32),
    page_size_mask: u64,
    pending_events: std::collections::VecDeque<Vec<u8>>,
}

impl VirtioIommuCore {
    pub fn new() -> Self {
        VirtioIommuCore {
            queues: (0..2).map(|_| Ring::new()).collect(),
            domains: HashMap::new(),
            attached: HashMap::new(),
            input_range: (0, 0xffff_ffff),
            domain_range: (0, 0xffff_ffff),
            page_size_mask: 0xfff, // 4 KiB pages
            pending_events: std::collections::VecDeque::new(),
        }
    }

    /// Translate an IOVA for a device: identity when unattached or bypass, else via its domain's
    /// mapping table. Returns None when no mapping covers the address (translation fault).
    pub fn translate(&self, device_id: u32, iova: u64) -> Option<u64> {
        let Some(&dom) = self.attached.get(&device_id) else {
            return Some(iova); // bypass
        };
        let d = self.domains.get(&dom)?;
        if d.mappings.is_empty() {
            return Some(iova); // empty domain = bypass semantics for this first cut
        }
        for (base, m) in d.mappings.iter() {
            if iova >= *base && iova < base.saturating_add(m.size) {
                return Some(m.phys + (iova - *base));
            }
        }
        None
    }

    /// Number of mappings in a domain (diagnostics/tests).
    pub fn mapping_count(&self, domain: u32) -> usize {
        self.domains.get(&domain).map(|d| d.mappings.len()).unwrap_or(0)
    }

    fn reply(req_type: u8, status: u8, payload: &[u8]) -> Vec<u8> {
        let total = 8 + payload.len();
        let mut v = Vec::with_capacity(total);
        v.push(req_type);
        v.push(status);
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn handle_req(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 8 {
            return Some(Self::reply(0, STATUS_INVALID, &[]));
        }
        let typ = req[0];
        let payload = &req[8..];
        match typ {
            REQ_PROBE => {
                // Probe request: device id u32 at payload[0..4].
                // Response properties: u16 len + list of {u8 type, u8 reserved, u16 len, data...}
                let mut props = Vec::new();
                // PROBE_P_BYPASS: len 0 property
                props.extend_from_slice(&[PROBE_P_BYPASS, 0, 0, 0]);
                let mut p = Vec::new();
                p.extend_from_slice(&(props.len() as u16).to_le_bytes());
                p.extend_from_slice(&props);
                Some(Self::reply(REQ_PROBE, STATUS_OK, &p))
            }
            REQ_ATTACH => {
                if payload.len() < 12 {
                    return Some(Self::reply(REQ_ATTACH, STATUS_INVALID, &[]));
                }
                let device = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let domain = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                if domain < self.domain_range.0 || domain > self.domain_range.1 {
                    return Some(Self::reply(REQ_ATTACH, STATUS_INVALID, &[]));
                }
                if let Some(old) = self.attached.insert(device, domain) {
                    if let Some(d) = self.domains.get_mut(&old) {
                        d.devices.retain(|&x| x != device);
                    }
                }
                self.domains.entry(domain).or_default().devices.push(device);
                Some(Self::reply(REQ_ATTACH, STATUS_OK, &[]))
            }
            REQ_DETACH => {
                if payload.len() < 4 {
                    return Some(Self::reply(REQ_DETACH, STATUS_INVALID, &[]));
                }
                let device = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                if let Some(dom) = self.attached.remove(&device) {
                    if let Some(d) = self.domains.get_mut(&dom) {
                        d.devices.retain(|&x| x != device);
                    }
                }
                Some(Self::reply(REQ_DETACH, STATUS_OK, &[]))
            }
            REQ_MAP => {
                // virtio_iommu_req_map: domain u32, virt_addr u64, phys_addr u64, size u64, flags u32
                if payload.len() < 32 {
                    return Some(Self::reply(REQ_MAP, STATUS_INVALID, &[]));
                }
                let domain = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let virt = u64::from_le_bytes(payload[4..12].try_into().unwrap());
                let phys = u64::from_le_bytes(payload[12..20].try_into().unwrap());
                let size = u64::from_le_bytes(payload[20..28].try_into().unwrap());
                let flags = u32::from_le_bytes(payload[28..32].try_into().unwrap());
                if size == 0 || virt % 4096 != 0 || phys % 4096 != 0 || size % 4096 != 0 {
                    return Some(Self::reply(REQ_MAP, STATUS_INVALID, &[]));
                }
                if virt > self.input_range.1 as u64 || virt.saturating_add(size) > self.input_range.1 as u64 + 1 {
                    return Some(Self::reply(REQ_MAP, STATUS_INVALID, &[]));
                }
                let d = self.domains.entry(domain).or_default();
                // Remove overlapping mappings then insert.
                d.mappings.retain(|(b, m)| {
                    let e = b.saturating_add(m.size);
                    e <= virt || *b >= virt.saturating_add(size)
                });
                d.mappings.push((virt, Mapping { phys, size, flags }));
                Some(Self::reply(REQ_MAP, STATUS_OK, &[]))
            }
            REQ_UNMAP => {
                // virtio_iommu_req_unmap: domain u32, virt_addr u64, size u64, reserved[3] u32
                if payload.len() < 20 {
                    return Some(Self::reply(REQ_UNMAP, STATUS_INVALID, &[]));
                }
                let domain = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let virt = u64::from_le_bytes(payload[4..12].try_into().unwrap());
                let size = u64::from_le_bytes(payload[12..20].try_into().unwrap());
                let d = self.domains.entry(domain).or_default();
                let before = d.mappings.len();
                d.mappings.retain(|(b, m)| {
                    let e = b.saturating_add(m.size);
                    e <= virt || *b >= virt.saturating_add(size)
                });
                let removed = before - d.mappings.len();
                let mut p = Vec::new();
                p.extend_from_slice(&(removed as u32).to_le_bytes());
                Some(Self::reply(REQ_UNMAP, STATUS_OK, &p))
            }
            _ => Some(Self::reply(typ, STATUS_UNSUPPORTED, &[])),
        }
    }

    fn process<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut reqs = Vec::new();
        {
            let mut ring = std::mem::take(&mut self.queues[0]);
            let mut chains: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
            ring.collect_avail(mem, &mut chains);
            for (head, chain) in chains {
                let mut buf = Vec::new();
                let mut writable: Vec<(u64, u32)> = Vec::new();
                for d in chain.iter() {
                    if d.flags & 2 == 0 {
                        let mut b = vec![0u8; d.len as usize];
                        if mem.read_bytes(d.addr, &mut b).is_ok() {
                            buf.extend_from_slice(&b);
                        }
                    } else {
                        writable.push((d.addr, d.len));
                    }
                }
                reqs.push((buf, writable, head));
            }
            self.queues[0] = ring;
        }
        if reqs.is_empty() {
            return false;
        }
        let mut any = false;
        for (req, writable, head) in reqs {
            let resp = self.handle_req(&req).unwrap_or_default();
            let mut written = 0u32;
            let mut off = 0usize;
            for (addr, len) in writable.iter() {
                let take = (*len as usize).min(resp.len().saturating_sub(off));
                if take == 0 {
                    break;
                }
                if mem.write_bytes(*addr, &resp[off..off + take]).is_err() {
                    break;
                }
                off += take;
                written += take as u32;
            }
            let mut ring = std::mem::take(&mut self.queues[0]);
            ring.post_used(mem, head, written);
            self.queues[0] = ring;
            any = true;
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
            return 1;
        }
        (1 << F_INPUT_RANGE)
            | (1 << F_DOMAIN_RANGE)
            | (1 << F_MAP_UNMAP)
            | (1 << F_PROBE)
            | (1 << F_BYPASS)
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.page_size_mask.to_le_bytes());
        out.extend_from_slice(&self.input_range.0.to_le_bytes());
        out.extend_from_slice(&self.input_range.1.to_le_bytes());
        out.extend_from_slice(&self.domain_range.0.to_le_bytes());
        out.extend_from_slice(&self.domain_range.1.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // probe_size
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify(&mut self, qidx: usize, mem: &GuestMemoryMmap) -> bool {
        match qidx {
            0 => self.process(mem),
            1 => false,
            _ => false,
        }
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.domains.clear();
        self.attached.clear();
        self.pending_events.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn req(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(typ);
        v.push(0);
        v.extend_from_slice(&0u16.to_le_bytes());
        let total = 8 + payload.len();
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v.extend_from_slice(payload);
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
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 28);
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 0xfff);
        assert_eq!(u32::from_le_bytes(cfg[8..12].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(cfg[12..16].try_into().unwrap()), 0xffff_ffff);
        assert_eq!(d.queues().len(), 2, "request + event");
        let p = VirtioPci::new(VirtioIommuCore::new(), 21);
        assert_eq!(p.device_id(), 0x1057, "0x1040 + 23");
    }

    #[test]
    fn probe_attach_map_unmap_translate() {
        let mut d = VirtioIommuCore::new();
        // PROBE device 0
        let mut p = 0u32.to_le_bytes().to_vec();
        p.extend_from_slice(&[0u8; 4]);
        let r = d.handle_req(&req(REQ_PROBE, &p)).unwrap();
        assert_eq!(r[0], REQ_PROBE);
        assert_eq!(r[1], STATUS_OK);
        assert_eq!(u16::from_le_bytes([r[8], r[9]]) as usize, 4);
        assert_eq!(r[10], PROBE_P_BYPASS);
        // Unattached device translates identity
        assert_eq!(d.translate(0, 0x1234), Some(0x1234));
        // ATTACH device 0 -> domain 1
        let mut p = Vec::new();
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&[0u8; 4]);
        let r = d.handle_req(&req(REQ_ATTACH, &p)).unwrap();
        assert_eq!(r[1], STATUS_OK);
        // MAP domain 1: iova 0x1000 -> phys 0x8000, size 0x2000
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&0x1000u64.to_le_bytes());
        p.extend_from_slice(&0x8000u64.to_le_bytes());
        p.extend_from_slice(&0x2000u64.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        let r = d.handle_req(&req(REQ_MAP, &p)).unwrap();
        assert_eq!(r[1], STATUS_OK);
        assert_eq!(d.mapping_count(1), 1);
        assert_eq!(d.translate(0, 0x1000), Some(0x8000));
        assert_eq!(d.translate(0, 0x2fff), Some(0x9fff));
        assert_eq!(d.translate(0, 0x3000), None, "outside mapping faults");
        // invalid (unaligned) MAP rejected
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&0x1001u64.to_le_bytes());
        p.extend_from_slice(&0x8000u64.to_le_bytes());
        p.extend_from_slice(&0x1000u64.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        let r = d.handle_req(&req(REQ_MAP, &p)).unwrap();
        assert_eq!(r[1], STATUS_INVALID);
        // UNMAP
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&0x1000u64.to_le_bytes());
        p.extend_from_slice(&0x2000u64.to_le_bytes());
        p.extend_from_slice(&[0u8; 12]);
        let r = d.handle_req(&req(REQ_UNMAP, &p)).unwrap();
        assert_eq!(r[1], STATUS_OK);
        assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), 1);
        assert_eq!(d.mapping_count(1), 0);
        // DETACH -> identity again
        let r = d.handle_req(&req(REQ_DETACH, &0u32.to_le_bytes())).unwrap();
        assert_eq!(r[1], STATUS_OK);
        assert_eq!(d.translate(0, 0x1234), Some(0x1234));
    }

    #[test]
    fn request_queue_roundtrip() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioIommuCore::new();
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        q.set_ready(true);
        let mut rq = req(REQ_PROBE, &[0, 0, 0, 0, 0, 0, 0, 0]);
        rq.truncate(16);
        m.write_slice(&rq, GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&(rq.len() as u32).to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes());
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        de[24..28].copy_from_slice(&64u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut rb = [0u8; 2];
        m.read_slice(&mut rb, GuestAddress(0x5000)).unwrap();
        assert_eq!(rb[0], REQ_PROBE);
        assert_eq!(rb[1], STATUS_OK);
    }
}
