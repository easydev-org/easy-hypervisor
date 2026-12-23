//! Shared virtio-mmio (version 2, modern) transport.
//!
//! Every virtio device in this crate (blk, net, gpu, input, balloon) used to carry its OWN copy of the
//! same transport: the 20 register-offset constants plus a `read(offset)`/`write(offset,data)` that
//! decoded those registers to/from little-endian u32 and ran the same feature-negotiation / queue-setup /
//! status state machine. Only a few things actually differ per device:
//!
//!   * the device id and the feature words it advertises,
//!   * its config-space bytes (capacity, MAC, resolution, ...),
//!   * what QUEUE_NOTIFY does (drain a queue) and any extra work on STATUS reset / INTERRUPT_ACK.
//!
//! This module owns the register offsets and the decode ONCE. A device embeds a [`Transport`] (the POD
//! of shared state fields) and its own `queues: [Ring]`, and calls the free functions [`read`] and
//! [`write`] from its own `read`/`write` method. They are free functions (not methods on a trait) so the
//! device can pass `&self.tp`, `&self.info`, `&self.queues` (shared) or `&mut self.tp`, `&mut self.queues`
//! (disjoint mutable borrows) without the borrow checker aliasing `&mut self`.
//!
//! `write` does NOT call into the device while holding the queue borrow: it returns a [`WriteOutcome`]
//! telling the device what device-specific action remains (reset bookkeeping, interrupt-ack extra work, a
//! private register, or "queue N was notified — drain it now"), and the device performs that with its
//! full `&mut self` after the transport borrow has ended. This is the borrow-safe way to factor the
//! decode out and keep every device's behaviour byte-for-byte identical.

use crate::virtio_ring::Ring;

// --- shared virtio-mmio register offsets (virtio 1.2 §4.2.2) --------------------------------
pub const MAGIC: u64 = 0x000;
pub const VERSION: u64 = 0x004;
pub const DEVICE_ID: u64 = 0x008;
pub const VENDOR_ID: u64 = 0x00c;
pub const DEVICE_FEATURES: u64 = 0x010;
pub const DEVICE_FEATURES_SEL: u64 = 0x014;
pub const DRIVER_FEATURES: u64 = 0x020;
pub const DRIVER_FEATURES_SEL: u64 = 0x024;
pub const QUEUE_SEL: u64 = 0x030;
pub const QUEUE_NUM_MAX: u64 = 0x034;
pub const QUEUE_NUM: u64 = 0x038;
pub const QUEUE_READY: u64 = 0x044;
pub const QUEUE_NOTIFY: u64 = 0x050;
pub const INTERRUPT_STATUS: u64 = 0x060;
pub const INTERRUPT_ACK: u64 = 0x064;
pub const STATUS: u64 = 0x070;
pub const QUEUE_DESC_LOW: u64 = 0x080;
pub const QUEUE_DESC_HIGH: u64 = 0x084;
pub const QUEUE_DRIVER_LOW: u64 = 0x090;
pub const QUEUE_DRIVER_HIGH: u64 = 0x094;
pub const QUEUE_DEVICE_LOW: u64 = 0x0a0;
pub const QUEUE_DEVICE_HIGH: u64 = 0x0a4;
/// Shared-memory region selector / geometry (virtio 1.2 §4.2.2, 0x0ac..0x0bc).
pub const SHM_SEL: u64 = 0x0ac;
pub const SHM_LEN_LOW: u64 = 0x0b0;
pub const SHM_LEN_HIGH: u64 = 0x0b4;
pub const SHM_BASE_LOW: u64 = 0x0b8;
pub const SHM_BASE_HIGH: u64 = 0x0bc;
pub const CONFIG_GENERATION: u64 = 0x0fc;
pub const CONFIG_SPACE: u64 = 0x100;

/// "virt" magic the driver checks first.
pub const MAGIC_VIRT: u32 = 0x7472_6976;
/// "EASY" vendor id.
pub const VENDOR_EASY: u32 = 0x4541_5359;
/// The mmio transport version we implement (modern, version 2).
pub const MMIO_VERSION: u32 = 2;

/// The shared transport state a device embeds. One field per register group the transport decodes.
#[derive(Default)]
pub struct Transport {
    pub device_features_sel: u32,
    pub driver_features: u64,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub status: u32,
    pub config_generation: u32,
}

impl Transport {
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn snapshot_into(&self, w: &mut crate::snapshot::W) {
        w.u32(self.device_features_sel);
        w.u64(self.driver_features);
        w.u32(self.driver_features_sel);
        w.u32(self.queue_sel);
        w.u32(self.interrupt_status);
        w.u32(self.status);
        w.u32(self.config_generation);
    }
    pub(crate) fn restore_from(r: &mut crate::snapshot::R<'_>) -> Option<Self> {
        Some(Transport {
            device_features_sel: r.u32()?,
            driver_features: r.u64()?,
            driver_features_sel: r.u32()?,
            queue_sel: r.u32()?,
            interrupt_status: r.u32()?,
            status: r.u32()?,
            config_generation: r.u32()?,
        })
    }
}

/// Read-only device facts the transport needs to answer identity/feature/config reads.
pub trait DevInfo {
    /// The virtio device id (blk=2, net=1, gpu=16, input=18, balloon=5).
    fn device_id(&self) -> u32;
    /// The PCI/MMIO vendor id the device reports (ours is "EASY"; a device that must match a real
    /// vendor, e.g. virtio-input's 0x1af4, overrides this).
    fn vendor_id(&self) -> u32 {
        VENDOR_EASY
    }
    /// Feature word selected by `DEVICE_FEATURES_SEL` (0 or 1). Word 1 bit 0 must be
    /// VIRTIO_F_VERSION_1 for a modern device (the kernel rejects a device without it).
    fn features_word(&self, sel: u32) -> u32;
    /// Append the device's config-space bytes (little-endian, per the device spec).
    fn config_bytes(&self, out: &mut Vec<u8>);
    /// The value to return for INTERRUPT_STATUS. Default: the transport's `interrupt_status`. A device
    /// whose IRQ-status word is more than the transport flag (e.g. virtio-blk ORs in a worker-pending
    /// bit derived from its async completion counters) overrides this.
    fn interrupt_status(&self, transport_value: u32) -> u32 {
        transport_value
    }
}

fn le_u32(data: &[u8]) -> u32 {
    let mut v = [0u8; 4];
    for (i, b) in data.iter().take(4).enumerate() {
        v[i] = *b;
    }
    u32::from_le_bytes(v)
}

fn store_le_u32(data: &mut [u8], val: u32) {
    let bytes = val.to_le_bytes();
    for (k, b) in data.iter_mut().enumerate() {
        *b = bytes.get(k).copied().unwrap_or(0);
    }
}

/// The `read` decode for `offset`, in one place. `rings` are the device's queues (the transport reads
/// their address/ready/num words for the selected queue). Config space is served from `dev`.
pub fn read<D: DevInfo>(t: &Transport, dev: &D, rings: &[Ring], offset: u64, data: &mut [u8]) {
    // Config space: straight from the device's bytes.
    if offset >= CONFIG_SPACE {
        let mut cfg = Vec::new();
        dev.config_bytes(&mut cfg);
        let i = (offset - CONFIG_SPACE) as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = cfg.get(i + k).copied().unwrap_or(0);
        }
        return;
    }
    // Select the queue EXACTLY as the driver set QUEUE_SEL. Out-of-range -> None (no-op): a device
    // that models fewer rings than it advertises (e.g. virtio-input has 2 queues but we model only the
    // event queue) must IGNORE register writes for the unmodelled queue, not clamp them onto queue 0.
    // Reads of an unmodelled queue return 0, matching the old per-device behaviour.
    let q = rings.get(t.queue_sel as usize);
    let val: u32 = match offset {
        MAGIC => MAGIC_VIRT,
        VERSION => MMIO_VERSION,
        DEVICE_ID => dev.device_id(),
        VENDOR_ID => dev.vendor_id(),
        QUEUE_NUM_MAX => crate::virtio_ring::QUEUE_MAX as u32,
        INTERRUPT_STATUS => dev.interrupt_status(t.interrupt_status),
        STATUS => t.status,
        CONFIG_GENERATION => t.config_generation,
        DEVICE_FEATURES => dev.features_word(t.device_features_sel),
        QUEUE_DESC_LOW => q.map(|r| r.desc as u32).unwrap_or(0),
        QUEUE_DESC_HIGH => q.map(|r| (r.desc >> 32) as u32).unwrap_or(0),
        QUEUE_DRIVER_LOW => q.map(|r| r.avail as u32).unwrap_or(0),
        QUEUE_DRIVER_HIGH => q.map(|r| (r.avail >> 32) as u32).unwrap_or(0),
        QUEUE_DEVICE_LOW => q.map(|r| r.used as u32).unwrap_or(0),
        QUEUE_DEVICE_HIGH => q.map(|r| (r.used >> 32) as u32).unwrap_or(0),
        QUEUE_READY => q.map(|r| r.ready as u32).unwrap_or(0),
        QUEUE_NUM => q.map(|r| r.num).unwrap_or(0),
        // virtio-mmio carries no shared-memory regions (QEMU's virtio-mmio does not implement
        // SHM_SEL either): report length = ~0 so drivers treat the cache region as absent instead
        // of accepting a bogus addr=0/len=0 region (which made virtiofs fail probe with -EBUSY).
        SHM_LEN_LOW | SHM_LEN_HIGH => u32::MAX,
        _ => 0,
    };
    store_le_u32(data, val);
}

/// What the device must still do after [`write`] programmed the transport registers.
pub enum WriteOutcome {
    /// Nothing device-specific (the common case).
    None,
    /// QUEUE_NOTIFY wrote `queue`: the device should drain that queue from guest memory now.
    Notify(usize),
    /// STATUS was written 0 (reset): the device may reset its own bookkeeping beyond the transport
    /// queues (which the transport already reset).
    StatusReset,
    /// INTERRUPT_ACK wrote `val`: the device may do extra ack bookkeeping (e.g. advance acked seq).
    InterruptAck(u32),
    /// A device-private register write the transport does not decode; the device handles it. Carries
    /// the offset (so a device can distinguish config-space bytes, e.g. virtio-input select/subsel)
    /// and the decoded 32-bit little-endian value.
    Extra(u64, u32),
}

/// The `write` decode for `offset`, in one place. Programmes the selected queue's address/ready/num
/// words, negotiates features, runs the status machine, and reports what the device must do next via
/// [`WriteOutcome`] (so the device handles notify/reset/ack with its own `&mut self`, never aliased
/// with the queue borrow). `num_queues` bounds the queue index for both QUEUE_SEL and QUEUE_NOTIFY.
pub fn write(t: &mut Transport, rings: &mut [Ring], num_queues: usize, offset: u64, data: &[u8]) -> WriteOutcome {
    let val = le_u32(data);
    // Program the queue the driver selected (QUEUE_SEL), NOT clamped: out-of-range -> no ring -> the
    // queue-register writes below are no-ops, so a device modelling only some of its queues ignores
    // the others (virtio-input: 2 queues advertised, only the event queue modelled).
    let qsel = t.queue_sel as usize;
    match offset {
        DEVICE_FEATURES_SEL => t.device_features_sel = val,
        DRIVER_FEATURES => {
            if t.driver_features_sel == 0 {
                t.driver_features = (t.driver_features & !0xffff_ffff) | val as u64;
            } else {
                t.driver_features = (t.driver_features & 0xffff_ffff) | ((val as u64) << 32);
            }
        }
        DRIVER_FEATURES_SEL => t.driver_features_sel = val,
        QUEUE_SEL => t.queue_sel = val,
        QUEUE_NUM => {
            if let Some(q) = rings.get_mut(qsel) {
                q.set_num(val);
            }
        }
        QUEUE_READY => {
            // virtio 1.2 §4.2.3.4: writing 0 RESETS the queue (addresses + state).
            if let Some(q) = rings.get_mut(qsel) {
                q.set_ready(val != 0);
            }
        }
        QUEUE_DESC_LOW => {
            if let Some(q) = rings.get_mut(qsel) {
                q.desc = (q.desc & !0xffff_ffff) | val as u64;
            }
        }
        QUEUE_DESC_HIGH => {
            if let Some(q) = rings.get_mut(qsel) {
                q.desc = (q.desc & 0xffff_ffff) | ((val as u64) << 32);
            }
        }
        QUEUE_DRIVER_LOW => {
            if let Some(q) = rings.get_mut(qsel) {
                q.avail = (q.avail & !0xffff_ffff) | val as u64;
            }
        }
        QUEUE_DRIVER_HIGH => {
            if let Some(q) = rings.get_mut(qsel) {
                q.avail = (q.avail & 0xffff_ffff) | ((val as u64) << 32);
            }
        }
        QUEUE_DEVICE_LOW => {
            if let Some(q) = rings.get_mut(qsel) {
                q.used = (q.used & !0xffff_ffff) | val as u64;
            }
        }
        QUEUE_DEVICE_HIGH => {
            if let Some(q) = rings.get_mut(qsel) {
                q.used = (q.used & 0xffff_ffff) | ((val as u64) << 32);
            }
        }
        SHM_SEL | SHM_LEN_LOW | SHM_LEN_HIGH | SHM_BASE_LOW | SHM_BASE_HIGH => {}
        QUEUE_NOTIFY => {
            let n = num_queues.max(1);
            let q = (val as usize).min(n - 1);
            return WriteOutcome::Notify(q);
        }
        INTERRUPT_ACK => {
            t.interrupt_status &= !val;
            return WriteOutcome::InterruptAck(val);
        }
        STATUS => {
            t.status = val;
            if val == 0 {
                for q in rings.iter_mut() {
                    *q = Ring::new();
                }
                return WriteOutcome::StatusReset;
            }
        }
        _ => return WriteOutcome::Extra(offset, val),
    }
    WriteOutcome::None
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    struct Probe;
    impl DevInfo for Probe {
        fn device_id(&self) -> u32 {
            0x42
        }
        fn features_word(&self, sel: u32) -> u32 {
            if sel == 1 { 1 } else { 0 }
        }
        fn config_bytes(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&[0xaa, 0xbb]);
        }
    }

    #[test]
    fn identity_and_config() {
        let dev = Probe;
        let t = Transport::new();
        let rings = [Ring::new()];
        let mut b = [0u8; 4];
        read(&t, &dev, &rings, MAGIC, &mut b);
        assert_eq!(u32::from_le_bytes(b), MAGIC_VIRT);
        read(&t, &dev, &rings, VERSION, &mut b);
        assert_eq!(u32::from_le_bytes(b), 2);
        read(&t, &dev, &rings, DEVICE_ID, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x42);
        let mut cb = [0u8; 2];
        read(&t, &dev, &rings, CONFIG_SPACE, &mut cb);
        assert_eq!(cb, [0xaa, 0xbb]);
    }

    #[test]
    fn queue_addr_roundtrip_and_status_reset() {
        let mut t = Transport::new();
        let mut rings = [Ring::new()];
        let val = 0x1234_5678_9abc_def0u64;
        assert!(matches!(
            write(&mut t, &mut rings, 1, QUEUE_DESC_LOW, &(val as u32).to_le_bytes()),
            WriteOutcome::None
        ));
        write(&mut t, &mut rings, 1, QUEUE_DESC_HIGH, &((val >> 32) as u32).to_le_bytes());
        assert_eq!(rings[0].desc, val);
        // STATUS 0 resets
        assert!(matches!(
            write(&mut t, &mut rings, 1, STATUS, &0u32.to_le_bytes()),
            WriteOutcome::StatusReset
        ));
        assert_eq!(rings[0].desc, 0);
    }

    #[test]
    fn notify_returns_queue_index() {
        let mut t = Transport::new();
        let mut rings = [Ring::new(), Ring::new()];
        match write(&mut t, &mut rings, 2, QUEUE_NOTIFY, &1u32.to_le_bytes()) {
            WriteOutcome::Notify(q) => assert_eq!(q, 1),
            _ => panic!("expected Notify"),
        }
    }

    #[test]
    fn interrupt_ack_reports_value() {
        let mut t = Transport::new();
        let mut rings = [Ring::new()];
        t.interrupt_status = 0x1;
        match write(&mut t, &mut rings, 1, INTERRUPT_ACK, &1u32.to_le_bytes()) {
            WriteOutcome::InterruptAck(v) => assert_eq!(v, 1),
            _ => panic!("expected InterruptAck"),
        }
        assert_eq!(t.interrupt_status, 0);
    }

    #[test]
    fn shm_registers_report_no_region() {
        // QEMU's virtio-mmio has no shared-memory region: SHM_LEN reads ~0 so drivers (virtiofs)
        // skip DAX instead of accepting a bogus addr=0/len=0 region and failing probe with -EBUSY.
        let dev = Probe;
        let t = Transport::new();
        let rings = [Ring::new()];
        let mut b = [0u8; 4];
        read(&t, &dev, &rings, SHM_LEN_LOW, &mut b);
        assert_eq!(u32::from_le_bytes(b), u32::MAX);
        read(&t, &dev, &rings, SHM_LEN_HIGH, &mut b);
        assert_eq!(u32::from_le_bytes(b), u32::MAX);
        // Writes to SHM_SEL / SHM_BASE must be ignored by the transport (not forwarded as Extra).
        let mut t = Transport::new();
        let mut rings = [Ring::new()];
        assert!(matches!(
            write(&mut t, &mut rings, 1, SHM_SEL, &0u32.to_le_bytes()),
            WriteOutcome::None
        ));
        assert!(matches!(
            write(&mut t, &mut rings, 1, SHM_BASE_LOW, &0x1000u32.to_le_bytes()),
            WriteOutcome::None
        ));
        assert!(matches!(
            write(&mut t, &mut rings, 1, SHM_BASE_HIGH, &0u32.to_le_bytes()),
            WriteOutcome::None
        ));
    }

    #[test]
    fn interrupt_status_hook_overrides() {
        // A device can override the INTERRUPT_STATUS word (e.g. virtio-blk ORs in a worker-pending
        // bit); the default passthrough returns the transport value unchanged.
        struct Over;
        impl DevInfo for Over {
            fn device_id(&self) -> u32 { 0 }
            fn features_word(&self, _: u32) -> u32 { 0 }
            fn config_bytes(&self, _: &mut Vec<u8>) {}
            fn interrupt_status(&self, v: u32) -> u32 { v | 0x1 }
        }
        let t = Transport { interrupt_status: 0x2, ..Transport::new() };
        let rings = [Ring::new()];
        let mut b = [0u8; 4];
        read(&t, &Over, &rings, INTERRUPT_STATUS, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x3);
    }
}
