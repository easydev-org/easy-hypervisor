//! ARM GICv2 (distributor + per-CPU interfaces), up to `MAX_CPUS` CPUs and 128 interrupt
//! IDs (16 SGIs, 16 PPIs, 96 SPIs), placed like QEMU's `virt` board: distributor at `base`,
//! CPU interfaces at `base + 0x10000` (the accessing CPU is selected by the caller).
//!
//! SGIs and PPIs are banked per CPU; SPIs are shared and routed with ITARGETSR.
//! No security extensions and no virtualisation: all interrupts behave as non-secure
//! group 1 with a single enable bit per block.

use super::MAX_CPUS;

pub const NIRQ: usize = 128;
const SPURIOUS: u32 = 1023;

/// Per-CPU banked state for interrupt IDs 0..32 and the CPU interface registers.
#[derive(Clone)]
struct CpuIf {
    c_ctl: u32,
    pmr: u32,
    bpr: u32,
    enable: u32,
    /// Pending by software or an edge (PPIs; SGIs use `sgi_src`).
    pending: u32,
    active: u32,
    /// Current level of each PPI line.
    level: u32,
    prio: [u8; 32],
    /// For each SGI: the set of source CPUs with the SGI pending.
    sgi_src: [u8; 16],
}

impl Default for CpuIf {
    fn default() -> Self {
        CpuIf { c_ctl: 0, pmr: 0, bpr: 2, enable: 0, pending: 0, active: 0, level: 0, prio: [0; 32], sgi_src: [0; 16] }
    }
}

#[derive(Clone)]
pub struct Gic {
    ncpu: usize,
    d_ctl: u32,
    cpu: Vec<CpuIf>,
    group: u128,
    // shared SPI state (bits 32..128)
    s_enable: u128,
    s_pending: u128,
    s_active: u128,
    s_level: u128,
    s_prio: [u8; NIRQ],
    s_target: [u8; NIRQ],
    /// 1 = edge-triggered (ICFGR), 0 = level-sensitive (shared for PPIs and SPIs).
    edge: u128,
    /// Output to each CPU's IRQ pin.
    pub irq_line: Vec<bool>,
    // ---- GICv3 additions ------------------------------------------------------------------
    /// GICv3 mode: distributor uses the v3 register map (no GICv2 GICC/GICH windows; the CPU
    /// interface is the ICC_*_EL1 system register block), redistributors at redist_base, and the
    /// ITS at its_base.
    v3: bool,
    /// GICv3 GICR base (0x080a_0000) and ITS base (0x0808_0000).
    redist_base: u64,
    its_base: u64,
    /// ICC_*_EL1 CPU-interface state per CPU: SRE, PMR (v3 names in architecture), IGRPEN1,
    /// CTLR (EOImode), BPR1, plus the last acknowledged interrupt id.
    icc_sre: Vec<u32>,
    icc_ctlr: Vec<u32>,
    icc_pmr: Vec<u32>,
    icc_igrpen1: Vec<u32>,
    icc_bpr1: Vec<u32>,
    /// Per-CPU redistributor wake state (GICR_WAKER: bit 1 ProcessorSleep, bit 2 ChildrenAsleep).
    rd_waker: Vec<u32>,
    /// Per-CPU redistributor LPI control (GICR_CTLR: bit 0 EnableLPIs) and PROPBASER/PENDBASER.
    rd_ctlr: Vec<u64>,
    rd_propbaser: Vec<u64>,
    rd_pendbaser: Vec<u64>,
    /// GICv3 distributor control: ARE_NS (bit 4) + enable bits + DS.
    d_ctl_v3: u32,
    /// ITS: control, CBASER/CWRITER/CREADR, BASER[0..8], and the parsed command queue.
    its_ctl: u32,
    its_cbaser: u64,
    its_cwriter: u64,
    its_creadr: u64,
    its_baser: [u64; 8],
    /// ITS device table: device_id -> (itt_addr, itt_size) from MAPD.
    its_devices: std::collections::HashMap<u32, (u64, u32)>,
    /// ITS collections: collection_id -> target redistributor physical address from MAPC.
    its_collections: std::collections::HashMap<u16, u64>,
    /// ITS translations: (device_id, event_id) -> LPI id (INTID) from MAPTI.
    its_events: std::collections::HashMap<(u32, u32), u32>,
    /// Pending LPIs (INTID >= 8192) to deliver as SPIs... LPIs are delivered to the CPU via
    /// ICC_IAR1 as INTID; we track pending LPIs per CPU and their priority/group.
    lpi_pending: Vec<Vec<u32>>,
    /// LPI ID bits (from GITS_TYPER IDBITS) - we use 24 (0xFFFFFF) max.
    lpi_id_bits: u32,
}

impl Default for Gic {
    fn default() -> Self {
        Gic::new(1)
    }
}

impl Gic {
    pub fn new(ncpu: usize) -> Gic {
        let ncpu = ncpu.clamp(1, MAX_CPUS);
        Gic {
            ncpu,
            d_ctl: 0,
            cpu: vec![CpuIf::default(); ncpu],
            group: 0,
            s_enable: 0,
            s_pending: 0,
            s_active: 0,
            s_level: 0,
            s_prio: [0; NIRQ],
            // with a single CPU every SPI targets it by default (as in QEMU)
            s_target: [if ncpu == 1 { 1 } else { 0 }; NIRQ],
            edge: 0,
            irq_line: vec![false; ncpu],
            v3: false,
            redist_base: 0x080a_0000,
            its_base: 0x0808_0000,
            icc_sre: vec![0; ncpu],
            icc_ctlr: vec![0; ncpu],
            icc_pmr: vec![0xff; ncpu],
            icc_igrpen1: vec![0; ncpu],
            icc_bpr1: vec![0; ncpu],
            rd_waker: vec![0; ncpu],
            rd_ctlr: vec![0; ncpu],
            rd_propbaser: vec![0; ncpu],
            rd_pendbaser: vec![0; ncpu],
            d_ctl_v3: 0,
            its_ctl: 0x8000_0000, // QUIESCENT set while disabled
            its_cbaser: 0,
            its_cwriter: 0,
            its_creadr: 0,
            its_baser: [0; 8],
            its_devices: std::collections::HashMap::new(),
            its_collections: std::collections::HashMap::new(),
            its_events: std::collections::HashMap::new(),
            lpi_pending: vec![Vec::new(); ncpu],
            lpi_id_bits: 24,
        }
    }

    /// Set the number of implemented CPUs (the GICR_TYPER.LAST bit marks the last redistributor
    /// frame, which EDK2 uses to terminate its redistributor scan).
    pub fn set_ncpu(&mut self, n: usize) {
        let n = n.clamp(1, MAX_CPUS);
        if n == self.ncpu {
            return;
        }
        self.ncpu = n;
        self.cpu.resize_with(n, Default::default);
        self.irq_line.resize(n, false);
        self.icc_sre.resize(n, 0);
        self.icc_ctlr.resize(n, 0);
        self.icc_pmr.resize(n, 0xff);
        self.icc_igrpen1.resize(n, 0);
        self.icc_bpr1.resize(n, 0);
        self.rd_waker.resize(n, 0);
        self.rd_ctlr.resize(n, 0);
        self.rd_propbaser.resize(n, 0);
        self.rd_pendbaser.resize(n, 0);
        self.lpi_pending.resize_with(n, Vec::new);
    }

    /// Switch the GIC into GICv3 mode: distributor v3 register map, GICR redistributors
    /// at `redist_base` (32 KiB each, stride 0x20000), ITS at `its_base`.
    pub fn set_v3(&mut self, redist_base: u64, its_base: u64) {
        self.v3 = true;
        self.redist_base = redist_base;
        self.its_base = its_base;
        // GICv3 GICD_CTLR: ARE_NS (bit 4) + EnableGrp1NS (bit 0); default off until the guest writes.
        self.d_ctl_v3 = 0;
    }

    pub fn is_v3(&self) -> bool {
        self.v3
    }

    // ---- GICv3 / ITS registers -------------------------------------------------------------

    /// MMIO window size: GICv2 128 KiB (dist + cpu); GICv3 128 KiB dist + 64 KiB per redist + ITS 128 KiB.
    pub const V3_ITS_WINDOW: u64 = 0x2_0000;

    pub fn read_v3_dist(&mut self, cur: usize, off: u64) -> u64 { self.dist_read_v3(cur, off) }
    pub fn write_v3_dist(&mut self, cur: usize, off: u64, size: usize, val: u64) {
        self.dist_write_v3(cur, off, size, val);
        self.update_all();
    }
    pub fn read_redist(&mut self, cpu: usize, off: u64) -> u64 { self.redist_read(cpu, off) }
    pub fn write_redist(&mut self, cpu: usize, off: u64, size: usize, val: u64) {
        self.redist_write(cpu, off, size, val);
        self.update_all();
    }
    pub fn read_its(&mut self, off: u64) -> u64 { self.its_read(off) }
    pub fn write_its(&mut self, off: u64, size: usize, val: u64, ram: &[u8], ram_base: u64) {
        self.its_write(off, size, val, ram, ram_base);
    }

    /// GICv3 distributor register read (offsets from 0x0).
    fn dist_read_v3(&mut self, cur: usize, off: u64) -> u64 {
        match off {
            // GICD_CTLR: our model has no security extensions (GICD_TYPER.SecurityExtn == 0),
            // so GICD_CTLR.DS (Disable Security, bit 6) is RAO/WI. Windows' GICv3 HAL reads it
            // back (HalpGic3InitializeIoUnit) and returns STATUS_INVALID_DEVICE_STATE
            // (0xc0000184) if SingleSecurityState && DS==0 — which then made
            // HalpInterruptSelectController fail with 0xc000000e and bugcheck 0x5C.
            0x0000 => (self.d_ctl_v3 | 0x40) as u64,
            0x0004 => {
                // TYPER: [4:0] ITLinesNumber (we have 128 IDs -> 0? ITLinesNumber = (N/32)-1 = 3),
                // [7:5] CPUNumber, [10:8] SecurityExtn, [18:11]? [17] LPIS, [19:16] IDbits-1,
                // [23:20]? [25:19] number of LPIs.
                let ncpu = (self.ncpu as u64 - 1).min(7);
                // ITLinesNumber=3 (4*32=128 IRQs), IDbits-1=6 (128 IDs, 7 bits), LPIS=1.
                let typer = 3u64 | (ncpu << 5) | (1 << 17) | (6u64 << 19);
                typer
            }
            0x0008 => 0x0100_143b, // IIDR (ARM)
            0x000c => 0, // TYPER2
            0x0080..=0x00ff => Self::word(self.group, (off - 0x80) / 4),
            0x0100..=0x017f | 0x0180..=0x01ff => {
                let n = (off & 0x7f) / 4;
                self.bits_read(cur, n, |c| c.enable, self.s_enable)
            }
            0x0200..=0x027f | 0x0280..=0x02ff => self.pend_bits(cur, (off & 0x7f) / 4),
            0x0300..=0x037f | 0x0380..=0x03ff => {
                let n = (off & 0x7f) / 4;
                self.bits_read(cur, n, |c| c.active, self.s_active)
            }
            0x0400..=0x04ff => (0..4).fold(0u64, |a, k| {
                let id = (off - 0x400) as usize + k;
                a | (self.prio(cur, id) as u64) << (8 * k)
            }),
            0x0c00..=0x0c3f => {
                let first = ((off - 0xc00) / 4 * 16) as usize;
                (0..16).fold(0u64, |a, k| a | ((self.edge >> (first + k) & 1) as u64) << (2 * k + 1))
            }
            // GICD_IROUTER (0x6000): SPI n at 0x6000 + 8*n: affinity + IRM bit.
            0x6000..=0x6fff => {
                let spi = ((off - 0x6000) / 8) as usize;
                if spi < 32 { 0 } else { (self.s_target[spi] & 0xff) as u64 }
            }
            0xfe0 => 0x90,
            0xfe4 => 0xb4,
            0xffe8 => 0x3b, // GICD_PIDR2: arch = GICv3 (0x30)
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    fn dist_write_v3(&mut self, cur: usize, off: u64, size: usize, val: u64) {
        let v32 = val as u32 as u128;
        let blk = |o: u64, base: u64| ((o - base) / 4) as u32;
        match off {
            0x0000 => {
                // GICD_CTLR (non-secure view): DS(6), ARE_NS(4), ENABLE_G1A(1), ENABLE_G1(0).
                let mut v = val as u32;
                if v & (1 << 4) == 0 {
                    v &= !(1 << 4); // keep whatever; Linux sets ARE_NS
                }
                // RWP (bit 31) reads as 0 (no outstanding writes).
                v &= !(1 << 31);
                // DS (bit 6) is RAO/WI without security extensions.
                v |= 1 << 6;
                self.d_ctl_v3 = v;
                // Keep the v2 d_ctl enable bit in sync for update()/irq_line.
                self.d_ctl = if v & (3 << 0) != 0 { 1 } else { 0 };
            }
            0x0080..=0x00ff => {
                let n = blk(off, 0x80);
                self.group = (self.group & !(0xffff_ffffu128 << (32 * n))) | v32 << (32 * n);
            }
            0x0100..=0x017f => {
                let n = blk(off, 0x100);
                if n == 0 { self.cpu[cur].enable |= v32 as u32 } else { self.s_enable |= v32 << (32 * n) }
            }
            0x0180..=0x01ff => {
                let n = blk(off, 0x180);
                if n == 0 { self.cpu[cur].enable &= !(v32 as u32) } else { self.s_enable &= !(v32 << (32 * n)) }
            }
            0x0200..=0x027f => {
                let n = blk(off, 0x200);
                if n == 0 { self.cpu[cur].pending |= (v32 as u32) & !0xffff } else { self.s_pending |= v32 << (32 * n) }
            }
            0x0280..=0x02ff => {
                let n = blk(off, 0x280);
                if n == 0 { self.cpu[cur].pending &= !((v32 as u32) & !0xffff) } else { self.s_pending &= !(v32 << (32 * n)) }
            }
            0x0300..=0x037f => {
                let n = blk(off, 0x300);
                if n == 0 { self.cpu[cur].active |= v32 as u32 } else { self.s_active |= v32 << (32 * n) }
            }
            0x0380..=0x03ff => {
                let n = blk(off, 0x380);
                if n == 0 { self.cpu[cur].active &= !(v32 as u32) } else { self.s_active &= !(v32 << (32 * n)) }
            }
            0x0400..=0x04ff => {
                for k in 0..size.min(4) {
                    let id = (off - 0x400) as usize + k;
                    let p = (val >> (8 * k)) as u8;
                    if id < 32 { self.cpu[cur].prio[id] = p } else { self.s_prio[id] = p }
                }
            }
            0x0c00..=0x0c3f => {
                let first = ((off - 0xc00) / 4 * 16) as usize;
                if first >= 32 {
                    for k in 0..16 {
                        let bit = 1u128 << (first + k);
                        if val >> (2 * k + 1) & 1 == 1 { self.edge |= bit } else { self.edge &= !bit }
                    }
                }
            }
            0x6000..=0x6fff => {
                let spi = ((off - 0x6000) / 8) as usize;
                if spi >= 32 && spi < NIRQ {
                    // IROUTER: [7:0] Aff0 target; IRM bit 31 = any CPU. We are single-cluster: map
                    // Aff0 to the CPU index if in range, else CPU 0.
                    // s_target is a CPU bitmask; aff0 selects the CPU index within the cluster.
                    let aff0 = (val & 0xff) as u32;
                    let cpu = if (aff0 as usize) < self.ncpu { aff0 as usize } else { 0 };
                    self.s_target[spi] = 1u8 << cpu;
                }
            }
            _ => {}
        }
    }

    /// GICv3 redistributor (per-CPU) MMIO read. `cpu` is the redistributor index (stride 0x20000),
    /// `off` is relative to the redistributor base.
    fn redist_read(&mut self, cpu: usize, off: u64) -> u64 {
        let cpu = cpu.min(self.ncpu - 1);
        if off < 0x1_0000 {
            // RD_base registers.
            match off {
                0x0000 => self.rd_ctlr[cpu],
                0x0004 => 0x0100_143b, // IIDR
                0x0008 => {
                    // GICR_TYPER: [63:32] affinity (Aff0 = cpu), PLPIS bit0, LAST bit4.
                    let aff = (cpu as u64) << 32;
                    aff | 1 | (if cpu == self.ncpu - 1 { 1 << 4 } else { 0 })
                }
                0x0010 => 0,
                0x0014 => self.rd_waker[cpu] as u64, // WAKER: ChildrenAsleep clears when woken
                0x0070 => self.rd_propbaser[cpu],
                0x0078 => self.rd_pendbaser[cpu],
                0x00c0 => 0, // SYNCR: not busy
                0xffe8 => 0x3b, // PIDR2: GICv3
                _ => 0,
            }
        } else {
            // SGI_base registers (0x10000..0x20000): banked SGIs/PPIs plus enable/priority.
            let o = off - 0x1_0000;
            match o {
                // GICR_IGROUPR0, ISENABLER0, ICENABLER0, ISPENDR0, ICPENDR0, ISACTIVER0, ICACTIVER0
                0x0080 => self.cpu[cpu].enable as u64, // placeholder (not used by Linux)
                0x0100 => self.cpu[cpu].enable as u64,
                0x0200 => self.pend_bits(cpu, 0),
                0x0300 => self.cpu[cpu].active as u64,
                0x0400..=0x041f => {
                    let mut v = 0u64;
                    for k in 0..4u64 {
                        let id = ((o - 0x400) / 4 * 4 + k) as usize;
                        if id < 32 { v |= (self.cpu[cpu].prio[id] as u64) << (8 * k); }
                    }
                    v
                }
                0x0c00..=0x0c0f => {
                    // ICFGR0 (SGIs/PPIs): 2 bits per ID, edge bit at odd positions.
                    (0..16).fold(0u64, |a, k| a | (((self.edge >> k) & 1) as u64) << (2 * k + 1))
                }
                _ => 0,
            }
        }
    }

    fn redist_write(&mut self, cpu: usize, off: u64, size: usize, val: u64) {
        let cpu = cpu.min(self.ncpu - 1);
        if off < 0x1_0000 {
            match off {
                0x0000 => {
                    // GICR_CTLR: EnableLPIs(0), RWP(3) self-clears.
                    self.rd_ctlr[cpu] = val & 1;
                }
                0x0014 => {
                    // GICR_WAKER: bit1 ProcessorSleep. ChildrenAsleep (bit2) is set when asleep and
                    // clears once the redistributor is awake (we clear immediately).
                    let ps = (val as u32) & 2;
                    self.rd_waker[cpu] = ps;
                }
                0x0070 => self.rd_propbaser[cpu] = val,
                0x0078 => self.rd_pendbaser[cpu] = val,
                0x0040 => {
                    // GICR_SETLPIR: set LPI pending by INTID (val[31:0]).
                    let id = (val & 0xffff_ffff) as u32;
                    if id >= 8192 {
                        self.lpi_pending[cpu].push(id);
                        self.update_all();
                    }
                }
                0x0048 => {
                    // GICR_CLRLPIR
                    let id = (val & 0xffff_ffff) as u32;
                    self.lpi_pending[cpu].retain(|&x| x != id);
                }
                _ => {}
            }
        } else {
            let o = off - 0x1_0000;
            let v32 = val as u32;
            match o {
                0x0080 => {
                    // IGROUPR0 (banked SGIs/PPIs): ignore (all group 1)
                }
                0x0100 => self.cpu[cpu].enable |= v32,
                0x0180 => self.cpu[cpu].enable &= !v32,
                0x0200 => self.cpu[cpu].pending |= v32 & !0xffff,
                0x0280 => self.cpu[cpu].pending &= !(v32 & !0xffff),
                0x0300 => self.cpu[cpu].active |= v32,
                0x0380 => self.cpu[cpu].active &= !v32,
                0x0400..=0x041f => {
                    for k in 0..size.min(4) {
                        let id = ((o - 0x400) as usize) + k;
                        if id < 32 { self.cpu[cpu].prio[id] = (val >> (8 * k)) as u8; }
                    }
                }
                0x0c00..=0x0c0f => {
                    for k in 0..16 {
                        let bit = 1u32 << k;
                        if val >> (2 * k + 1) & 1 == 1 { self.cpu[cpu].pending |= bit & !0xffff; } // edge PPIs ignored
                    }
                    // record edge bits for PPIs 16..32 in the shared edge bitmap
                    for k in 16..32 {
                        let bit = 1u128 << k;
                        if val >> (2 * k + 1) & 1 == 1 { self.edge |= bit } else { self.edge &= !bit }
                    }
                }
                _ => {}
            }
        }
    }

    /// ITS MMIO read (offsets from ITS base): TYPER, IIDR, CBASER/CWRITER/CREADR, BASER[0..8].
    fn its_read(&mut self, off: u64) -> u64 {
        match off {
            0x0000 => {
                // QUIESCENT (bit31) is set whenever the ITS is not enabled.
                if self.its_ctl & 1 == 0 { 0x8000_0000 | (self.its_ctl & 0x7fff_ffff) as u64 } else { self.its_ctl as u64 }
            }
            0x0004 => 0x0100_143b,
            0x0008 => {
                // GITS_TYPER: PLPIS(0), ITT_ENTRY_SIZE=8 bytes -> 7 in bits [7:4], IDbits=24 ->
                // bits [12:8] = 23, Devbits=16 -> bits [17:13] = 15, PTA(19)=0, HCC=0.
                let idbits = self.lpi_id_bits as u64 - 1;
                let devbits = 15u64; // 16 bits device IDs
                let itt_es = 15u64; // 16-byte ITT entries (ITT_ENTRY_SIZE = size-1)
                let typer = 1u64 | (itt_es << 4) | (idbits << 8) | (devbits << 13);
                typer
            }
            0x0018 => 0, // MPIDR
            0x0080 => self.its_cbaser,
            0x0088 => self.its_cwriter,
            0x0090 => self.its_creadr,
            0x0100..=0x013f => {
                let i = ((off - 0x100) / 8) as usize;
                let v = self.its_baser[i];
                if i == 0 && v == 0 {
                    // BASER0: device table, 8-byte entries (7), 4K pages (PSZ=0), 64 pages (0x3f), type DEVICE(1).
                    (1u64 << 56) | (7u64 << 48) | (0x3fu64 << 12)
                } else if i == 1 && v == 0 {
                    // BASER1: collection table, 16-byte entries (15), 4K pages (PSZ=0), 64 pages,
                    // type COLLECTION(4). Windows' HalpItsAllocateCollectionTable scans GITS_BASER
                    // for a type-4 entry and returns STATUS_INVALID_DEVICE_STATE (0xc0000184) if
                    // none exists -> HalpItsInitialize -> HalpIommuInitializeAll -> bugcheck 0x5C.
                    (4u64 << 56) | (15u64 << 48) | (0x3fu64 << 12)
                } else {
                    v
                }
            }
            0xffe8 => 0x3b,
            _ => 0,
        }
    }

    fn its_write(&mut self, off: u64, _size: usize, val: u64, ram: &[u8], ram_base: u64) {
        match off {
            0x0000 => {
                // ENABLE bit0; QUIESCENT is read-only derived (set when disabled).
                self.its_ctl = val as u32 & 1;
            }
            0x0080 => self.its_cbaser = val,
            0x0088 => {
                // CWRITER: process ITS commands from CREADR to CWRITER in the command queue
                // at CBASER (guest RAM). Each command is 32 bytes.
                self.its_cwriter = val & 0xffff_ffff_ffff_fff0;
                self.its_process_cmds(ram, ram_base);
            }
            0x0100..=0x013f => {
                let i = ((off - 0x100) / 8) as usize;
                self.its_baser[i] = val;
            }
            0x10040 => {
                /* GITS_TRANSLATER: an MSI write; data = event_id. The device id comes from the
                 * bus-mastering PCI device writing; the PCIe MSI write data is the LPI event id
                 * and the address encodes the device id in the low 32 bits (PCI MSI address code:
                 * [31:16] = device id for ITS messages). Handle via msi_write(). */
            }
            _ => {}
        }
    }

    /// PCI MSI write to the ITS translater: `addr` low bits encode the device id (PCI MSI address:
    /// bits [31:20] include device id), `data` is the event id. Translate to an LPI via MAPD/MAPTI
    /// and deliver it to the collection target CPU.
    pub fn its_msi_write(&mut self, addr: u64, data: u32) {
        let devid = ((addr >> 16) & 0xffff) as u32;
        self.its_msi_write_dev(devid, data);
    }

    /// MSI from PCI device `devid` (bus<<8 | dev<<3 | fn) with event id `data`: look up the
    /// MAPTI translation and deliver the LPI to the target CPU.
    pub fn its_msi_write_dev(&mut self, devid: u32, data: u32) {
        let event = data & 0xffff;
        if let Some(&lpi) = self.its_events.get(&(devid, event)) {
            // Collection target: collection 0 -> CPU 0 (single cluster; all collections map to
            // the first online CPU in our simplified model).
            let cpu = 0usize.min(self.ncpu - 1);
            if lpi >= 8192 {
                if !self.lpi_pending[cpu].contains(&lpi) {
                    self.lpi_pending[cpu].push(lpi);
                }
                self.update_all();
            } else {
                self.pulse_spi(lpi);
            }
        }
    }

    fn its_process_cmds(&mut self, ram: &[u8], ram_base: u64) {
        if self.its_cbaser == 0 || self.its_cwriter <= self.its_creadr {
            return;
        }
        let base = self.its_cbaser & 0x000f_ffff_ffff_f000;
        let mut rd = self.its_creadr;
        let mut guard = 0;
        while rd < self.its_cwriter && guard < 1024 {
            guard += 1;
            let pa = base + rd;
            let Some(off) = pa.checked_sub(ram_base).map(|x| x as usize) else { break; };
            if off + 32 > ram.len() { break; }
            let w0 = u64::from_le_bytes(ram[off..off + 8].try_into().unwrap());
            let w1 = u64::from_le_bytes(ram[off + 8..off + 16].try_into().unwrap());
            let w2 = u64::from_le_bytes(ram[off + 16..off + 24].try_into().unwrap());
            let cmd = (w0 & 0xff) as u32;
            match cmd {
                0x08 => {
                    // MAPD: w0[7:0] cmd, w0[63:32] DevID; w1[4:0] ITT_Size, w1[63:8] ITT_Addr;
                    // w2[63] Valid.
                    let devid = (w0 >> 32) as u32;
                    let valid = w2 >> 63 & 1 == 1;
                    if valid {
                        let itt = w1 & 0x000f_ffff_ffff_ff00;
                        let size = 1u32 << (((w1 & 0x1f) as u32) + 1);
                        self.its_devices.insert(devid, (itt, size));
                    } else {
                        self.its_devices.remove(&devid);
                    }
                }
                0x09 => {
                    // MAPC: [7:0] cmd, w2[15:0] col_id, w2[63] valid, w2[51:16] target addr>>16.
                    let col = (w2 & 0xffff) as u16;
                    let valid = w2 >> 63 & 1 == 1;
                    if valid {
                        let target = (w2 & 0x000f_ffff_ffff_0000) << 16;
                        self.its_collections.insert(col, target);
                    } else {
                        self.its_collections.remove(&col);
                    }
                }
                0x0a => {
                    // MAPTI: [7:0] cmd, [63:32] devid, w1[31:0] event_id, w1[63:32] phys_id (LPI),
                    // w2[15:0] col_id.
                    let devid = (w0 >> 32) as u32;
                    let event = (w1 & 0xffff_ffff) as u32;
                    let lpi = (w1 >> 32) as u32;
                    self.its_events.insert((devid, event), lpi);
                }
                0x01 => { /* MOVI */ }
                0x0f => { /* DISCARD */ }
                0x0c | 0x0d => { /* INV / INVALL */ }
                0x03 | 0x04 => { /* INT / CLEAR */ }
                0x05 => { /* SYNC */ }
                _ => {}
            }
            rd = (rd + 32) & 0xffff_ffff_ffff_ffe0;
        }
        self.its_creadr = rd;
    }

    // ---- ICC_*_EL1 system register interface (GICv3 CPU interface) ---------------------------

    /// Read an ICC_*_EL1 system register (encoded as AArch64 sysreg key from MRS).
    pub fn icc_read(&self, cpu: usize, key: u32) -> Option<u64> {
        if !self.v3 { return None; }
        const fn sr(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
            (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
        }
        const SRE: u32 = sr(3, 0, 12, 12, 5);
        const CTLR: u32 = sr(3, 0, 12, 12, 4);
        const PMR: u32 = sr(3, 0, 4, 6, 0);
        const BPR1: u32 = sr(3, 0, 12, 12, 3);
        const IGRPEN1: u32 = sr(3, 0, 12, 12, 7);
        const IAR1: u32 = sr(3, 0, 12, 12, 0);
        const RPR1: u32 = sr(3, 0, 12, 11, 3);
        const HPPIR1: u32 = sr(3, 0, 12, 12, 2);
        const SRE_EL2: u32 = sr(3, 4, 12, 9, 5);
        let c = cpu.min(self.ncpu - 1);
        if key == SRE_EL2 {
            // ICC_SRE_EL2: SRE|DFB|DIB always set (system-register interface available at EL1).
            return Some(0x7);
        }
        match key {
            SRE => Some(self.icc_sre[c] as u64),
            CTLR => Some(self.icc_ctlr[c] as u64),
            PMR => Some(self.icc_pmr[c] as u64),
            BPR1 => Some(self.icc_bpr1[c] as u64),
            IGRPEN1 => Some(self.icc_igrpen1[c] as u64),
            IAR1 => {
                // Acknowledge: return the highest-priority pending interrupt (SGI/PPI/SPI/LPI).
                // Sync the ICC PMR/enable into the GIC's internal state first.
                Some(0) // read via icc_iar1() below (needs &mut)
            }
            RPR1 => Some(0xff),
            HPPIR1 => Some(0x3ff),
            _ => None,
        }
    }

    /// ICC_IAR1_EL1 read: acknowledge the highest pending interrupt (needs &mut for active/pending).
    pub fn icc_iar1(&mut self, cpu: usize) -> Option<u64> {
        if !self.v3 { return None; }
        let c = cpu.min(self.ncpu - 1);
        if self.icc_igrpen1[c] & 1 == 0 || self.d_ctl_v3 & 0x3 == 0 {
            return Some(0x3ff);
        }
        if self.rd_waker[c] & 2 != 0 {
            return Some(0x3ff); // redistributor asleep
        }
        // Apply the ICC PMR to the internal PMR so highest_pending uses it.
        self.cpu[c].pmr = self.icc_pmr[c];
        self.cpu[c].c_ctl = 1; // enable group 1
        self.d_ctl = 1;
        // LPIs first (INTID >= 8192), priority default.
        if let Some(&id) = self.lpi_pending[c].first() {
            self.lpi_pending[c].remove(0);
            return Some(id as u64);
        }
        match self.highest_pending(c) {
            Some((_, id)) => {
                // Mark active and clear pending like cpu_read IAR.
                if id < 16 {
                    let src = self.cpu[c].sgi_src[id];
                    let s = src.trailing_zeros();
                    self.cpu[c].sgi_src[id] &= !(1 << s);
                    self.cpu[c].active |= 1 << id;
                    let _ = s;
                } else if id < 32 {
                    self.cpu[c].active |= 1 << id;
                    if self.edge >> id & 1 == 1 { self.cpu[c].pending &= !(1 << id); }
                } else {
                    self.s_active |= 1u128 << id;
                    self.s_pending &= !(1u128 << id);
                }
                self.update(c);
                Some(id as u64)
            }
            None => Some(0x3ff),
        }
    }

    /// ICC_EOIR1_EL1 write: deactivate the interrupt.
    pub fn icc_eoir1(&mut self, cpu: usize, id: u64) -> bool {
        if !self.v3 { return false; }
        let c = cpu.min(self.ncpu - 1);
        let id = (id & 0x3ff) as usize;
        if id < 32 {
            self.cpu[c].active &= !(1 << id);
        } else {
            self.s_active &= !(1u128 << id);
        }
        self.update(c);
        true
    }

    /// ICC_*_EL1 system register writes.
    pub fn icc_write(&mut self, cpu: usize, key: u32, val: u64) -> bool {
        if !self.v3 { return false; }
        const fn sr(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
            (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
        }
        const SRE: u32 = sr(3, 0, 12, 12, 5);
        const CTLR: u32 = sr(3, 0, 12, 12, 4);
        const PMR: u32 = sr(3, 0, 4, 6, 0);
        const BPR1: u32 = sr(3, 0, 12, 12, 3);
        const IGRPEN1: u32 = sr(3, 0, 12, 12, 7);
        const EOIR1: u32 = sr(3, 0, 12, 12, 1);
        const DIR: u32 = sr(3, 0, 12, 11, 1);
        const SGI1R: u32 = sr(3, 0, 12, 11, 5);
        const ASGI1R: u32 = sr(3, 0, 12, 11, 6);
        const SRE_EL2: u32 = sr(3, 4, 12, 9, 5);
        let c = cpu.min(self.ncpu - 1);
        if key == SRE_EL2 {
            // Accept writes; keep SRE/DFB/DIB set (we always implement the sysreg interface).
            return true;
        }
        match key {
            SRE => { self.icc_sre[c] = (val as u32) | 0x7; } // SRE|DFB|DIB always implemented
            CTLR => { self.icc_ctlr[c] = val as u32 & 0x201; }
            PMR => { self.icc_pmr[c] = val as u32 & 0xff; self.cpu[c].pmr = self.icc_pmr[c]; }
            BPR1 => { self.icc_bpr1[c] = val as u32 & 7; }
            IGRPEN1 => { self.icc_igrpen1[c] = val as u32 & 1; }
            EOIR1 => { self.icc_eoir1(c, val); }
            DIR => { self.icc_eoir1(c, val); }
            SGI1R | ASGI1R => {
                // SGI generation: [25:24] aff3?, [23:16] aff2, [55:48] aff1; target list [15:0],
                // SGI id [27:24], aff0 [23:16]? GICv3 ICC_SGI1R_EL1 layout:
                //   [15:0] TargetList, [24:23]? [27:24] INTID, [39:32] Aff1, [23:16] Aff0...
                // Simplified: target list bits in [15:0], INTID in [27:24], Aff0 in [23:16].
                let intid = ((val >> 24) & 0xf) as usize;
                let list = (val & 0xffff) as u16;
                for t in 0..self.ncpu {
                    if list >> t & 1 == 1 && intid < 16 {
                        self.cpu[t].sgi_src[intid] |= 1 << c;
                    }
                }
                self.update_all();
            }
            _ => return false,
        }
        self.update_all();
        true
    }


    /// Drive interrupt line `id` on CPU `cpu`: PPI/SGI (id < 32) are banked per CPU, SPI (>= 32)
    /// is shared. Used by the `hv::Vm::set_arm_irq_line` bridge.
    pub fn set_line(&mut self, cpu: usize, id: u32, level: bool) {
        if id < 32 {
            self.set_ppi(cpu.min(self.ncpu - 1), id, level);
        } else {
            self.set_level(id, level);
        }
    }

    /// Trigger an edge-like shared SPI (MSI delivery via the GICv2m frame): sets the pending bit
    /// regardless of the level latches; cleared on acknowledge (IAR).
    pub fn pulse_spi(&mut self, id: u32) {
        if id >= 32 && (id as usize) < NIRQ {
            self.s_pending |= 1u128 << id;
            self.update_all();
        }
    }

    /// Drive a shared peripheral interrupt line (device SPIs).
    pub fn set_level(&mut self, id: u32, level: bool) {
        debug_assert!(id >= 32);
        let bit = 1u128 << id;
        let was = self.s_level & bit != 0;
        if level == was {
            return;
        }
        if level {
            self.s_level |= bit;
            if self.edge & bit != 0 {
                self.s_pending |= bit;
            }
        } else {
            self.s_level &= !bit;
        }
        self.update_all();
    }

    pub fn cpu_enable_bits(&self, cpu: usize) -> u32 { self.cpu[cpu.min(self.ncpu - 1)].enable }
    pub fn icc_igrpen1_bits(&self, cpu: usize) -> u32 { self.icc_igrpen1[cpu.min(self.ncpu - 1)] }
    pub fn d_ctl_v3_bits(&self) -> u32 { self.d_ctl_v3 }

    /// Drive a per-CPU peripheral interrupt line (PPI 16..32: the architected timers).
    pub fn set_ppi(&mut self, cpu: usize, id: u32, level: bool) {
        let bit = 1u32 << id;
        let c = &mut self.cpu[cpu];
        let was = c.level & bit != 0;
        if level == was {
            return;
        }
        if level {
            c.level |= bit;
            if self.edge >> id & 1 == 1 {
                c.pending |= bit;
            }
        } else {
            c.level &= !bit;
        }
        self.update(cpu);
    }

    fn enabled(&self, cpu: usize, id: usize) -> bool {
        if id < 32 { self.cpu[cpu].enable >> id & 1 == 1 } else { self.s_enable >> id & 1 == 1 }
    }

    fn active(&self, cpu: usize, id: usize) -> bool {
        if id < 32 { self.cpu[cpu].active >> id & 1 == 1 } else { self.s_active >> id & 1 == 1 }
    }

    fn prio(&self, cpu: usize, id: usize) -> u32 {
        (if id < 32 { self.cpu[cpu].prio[id] } else { self.s_prio[id] }) as u32
    }

    fn pending_eff(&self, cpu: usize, id: usize) -> bool {
        let edge = self.edge >> id & 1 == 1;
        if id < 16 {
            self.cpu[cpu].sgi_src[id] != 0
        } else if id < 32 {
            let c = &self.cpu[cpu];
            let level = if edge { 0 } else { c.level };
            (c.pending | level) >> id & 1 == 1
        } else {
            let (p, l) = (self.s_pending >> id & 1 == 1, self.s_level >> id & 1 == 1);
            p || (l && !edge)
        }
    }

    fn running_priority(&self, cpu: usize) -> u32 {
        (0..NIRQ).filter(|&i| self.active(cpu, i)).map(|i| self.prio(cpu, i)).min().unwrap_or(0x100)
    }

    /// Highest-priority pending, enabled, not-active interrupt that may preempt on `cpu`.
    fn highest_pending(&self, cpu: usize) -> Option<(u32, usize)> {
        let limit = self.cpu[cpu].pmr.min(self.running_priority(cpu));
        let mut best: Option<(u32, usize)> = None;
        for id in 0..NIRQ {
            if id >= 32 && self.s_target[id] >> cpu & 1 == 0 {
                continue;
            }
            if self.enabled(cpu, id) && !self.active(cpu, id) && self.pending_eff(cpu, id) {
                let p = self.prio(cpu, id);
                if p < limit && best.is_none_or(|(bp, _)| p < bp) {
                    best = Some((p, id));
                }
            }
        }
        best
    }

    fn update(&mut self, cpu: usize) {
        if self.v3 {
            // GICv3: the CPU interface is driven by ICC_IGRPEN1_EL1 + GICD_CTLR.EnableGrp1*,
            // and pending LPIs (from the ITS) or pending SGIs/PPIs/SPIs raise the IRQ line.
            let ctl_ok = self.d_ctl_v3 & 0x3 != 0;
            let cpu_ok = self.icc_igrpen1[cpu] & 1 != 0 && self.rd_waker[cpu] & 2 == 0;
            if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") {
                static LAST: std::sync::Mutex<Option<(usize, bool, bool, bool, bool, u64)>> = std::sync::Mutex::new(None);
                let pend_now = !self.lpi_pending[cpu].is_empty() || self.highest_pending(cpu).is_some();
                let in_kernel = true;
                let _ = in_kernel;
                let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
                let new = (cpu, ctl_ok, cpu_ok, pend_now, self.irq_line[cpu], self.d_ctl_v3 as u64 | (self.icc_igrpen1[cpu] as u64) << 32);
                if *g != Some(new) {
                    *g = Some(new);
                    eprintln!("[gic-upd] cpu={} ctl_ok={} cpu_ok={} pend={} line={} igrpen={:#x} dctl={:#x} en={:#x} waker={:#x} lpi={}",
                        cpu, ctl_ok, cpu_ok, pend_now, self.irq_line[cpu], self.icc_igrpen1[cpu], self.d_ctl_v3, self.cpu[cpu].enable, self.rd_waker[cpu], self.lpi_pending[cpu].len());
                }
            }
            let pend = !self.lpi_pending[cpu].is_empty() || self.highest_pending(cpu).is_some();
            self.irq_line[cpu] = ctl_ok && cpu_ok && pend;
            return;
        }
        self.irq_line[cpu] =
            self.d_ctl & 1 == 1 && self.cpu[cpu].c_ctl & 1 == 1 && self.highest_pending(cpu).is_some();
    }

    fn update_all(&mut self) {
        for c in 0..self.ncpu {
            self.update(c);
        }
    }

    /// Read from the GIC (`cur` = the accessing CPU: selects the CPU interface and banked registers).
    pub fn read(&mut self, cur: usize, off: u64, _size: usize) -> u64 {
        if off < 0x1_0000 {
            self.dist_read(cur, off)
        } else {
            self.cpu_read(cur, off - 0x1_0000)
        }
    }

    pub fn write(&mut self, cur: usize, off: u64, size: usize, val: u64) {
        if off < 0x1_0000 {
            self.dist_write(cur, off, size, val)
        } else {
            self.cpu_write(cur, off - 0x1_0000, val)
        }
        self.update_all();
    }

    fn word(v: u128, n: u64) -> u64 {
        (v >> (32 * n)) as u32 as u64
    }

    /// 32 bits of a per-ID bit-vector register: word 0 is banked, the rest shared.
    fn bits_read(&self, cur: usize, n: u64, banked: impl Fn(&CpuIf) -> u32, shared: u128) -> u64 {
        if n == 0 { banked(&self.cpu[cur]) as u64 } else { Self::word(shared, n) }
    }

    fn pend_bits(&self, cur: usize, n: u64) -> u64 {
        let mut v = 0u64;
        for k in 0..32usize {
            if self.pending_eff(cur, 32 * n as usize + k) {
                v |= 1 << k;
            }
        }
        v
    }

    fn dist_read(&mut self, cur: usize, off: u64) -> u64 {
        match off {
            0x000 => self.d_ctl as u64,
            0x004 => 3 | ((self.ncpu as u64 - 1) << 5), // ITLinesNumber = 3 (128 IDs), CPUNumber
            0x008 => 0x0200_143b,
            0x080..=0x0ff => Self::word(self.group, (off - 0x080) / 4),
            0x100..=0x17f | 0x180..=0x1ff => {
                let n = (off & 0x7f) / 4;
                self.bits_read(cur, n, |c| c.enable, self.s_enable)
            }
            0x200..=0x27f | 0x280..=0x2ff => self.pend_bits(cur, (off & 0x7f) / 4),
            0x300..=0x37f | 0x380..=0x3ff => {
                let n = (off & 0x7f) / 4;
                self.bits_read(cur, n, |c| c.active, self.s_active)
            }
            0x400..=0x4ff => (0..4).fold(0u64, |a, k| {
                let id = (off - 0x400) as usize + k;
                a | (self.prio(cur, id) as u64) << (8 * k)
            }),
            0x800..=0x8ff => {
                // ITARGETSR: SGI/PPI read as the accessing CPU, SPIs as written
                let base = (off - 0x800) as usize;
                (0..4).fold(0u64, |a, k| {
                    let id = base + k;
                    let t = if id < 32 { 1 << cur } else { self.s_target[id] };
                    a | (t as u64) << (8 * k)
                })
            }
            0xc00..=0xc3f => {
                // ICFGR: 2 bits per ID, bit 1 of each pair = edge
                let first = ((off - 0xc00) / 4 * 16) as usize;
                (0..16).fold(0u64, |a, k| a | ((self.edge >> (first + k) & 1) as u64) << (2 * k + 1))
            }
            0xf10..=0xf1f | 0xf20..=0xf2f => {
                // CPENDSGIR / SPENDSGIR: source CPUs per SGI, 4 SGIs per word
                let first = ((off & 0xf) as usize / 4) * 4;
                (0..4).fold(0u64, |a, k| a | (self.cpu[cur].sgi_src[first + k] as u64) << (8 * k))
            }
            0xfe0 => 0x90,
            0xfe4 => 0xb4,
            0xfe8 => 0x2b, // GICv2 architecture revision
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    fn dist_write(&mut self, cur: usize, off: u64, size: usize, val: u64) {
        let v32 = val as u32 as u128;
        let blk = |o: u64, base: u64| ((o - base) / 4) as u32;
        match off {
            0x000 => self.d_ctl = val as u32 & 1,
            0x080..=0x0ff => {
                let n = blk(off, 0x080);
                self.group = (self.group & !(0xffff_ffffu128 << (32 * n))) | v32 << (32 * n);
            }
            0x100..=0x17f => {
                let n = blk(off, 0x100);
                if n == 0 {
                    self.cpu[cur].enable |= v32 as u32;
                } else {
                    self.s_enable |= v32 << (32 * n);
                }
            }
            0x180..=0x1ff => {
                let n = blk(off, 0x180);
                if n == 0 {
                    self.cpu[cur].enable &= !(v32 as u32);
                } else {
                    self.s_enable &= !(v32 << (32 * n));
                }
            }
            0x200..=0x27f => {
                let n = blk(off, 0x200);
                if n == 0 {
                    self.cpu[cur].pending |= (v32 as u32) & !0xffff; // SGIs are not writable here
                } else {
                    self.s_pending |= v32 << (32 * n);
                }
            }
            0x280..=0x2ff => {
                let n = blk(off, 0x280);
                if n == 0 {
                    self.cpu[cur].pending &= !((v32 as u32) & !0xffff);
                } else {
                    self.s_pending &= !(v32 << (32 * n));
                }
            }
            0x300..=0x37f => {
                let n = blk(off, 0x300);
                if n == 0 {
                    self.cpu[cur].active |= v32 as u32;
                } else {
                    self.s_active |= v32 << (32 * n);
                }
            }
            0x380..=0x3ff => {
                let n = blk(off, 0x380);
                if n == 0 {
                    self.cpu[cur].active &= !(v32 as u32);
                } else {
                    self.s_active &= !(v32 << (32 * n));
                }
            }
            0x400..=0x4ff => {
                for k in 0..size.min(4) {
                    let id = (off - 0x400) as usize + k;
                    let p = (val >> (8 * k)) as u8;
                    if id < 32 { self.cpu[cur].prio[id] = p } else { self.s_prio[id] = p }
                }
            }
            0x800..=0x8ff => {
                for k in 0..size.min(4) {
                    let id = (off - 0x800) as usize + k;
                    if id >= 32 {
                        self.s_target[id] = (val >> (8 * k)) as u8 & ((1u16 << self.ncpu) - 1) as u8;
                    }
                }
            }
            0xc00..=0xc3f => {
                let first = ((off - 0xc00) / 4 * 16) as usize;
                if first >= 32 {
                    for k in 0..16 {
                        let bit = 1u128 << (first + k);
                        if val >> (2 * k + 1) & 1 == 1 {
                            self.edge |= bit;
                        } else {
                            self.edge &= !bit;
                        }
                    }
                }
            }
            0xf00 => {
                // SGIR: [25:24] filter, [23:16] target list, [3:0] id
                let (filter, list, id) = (val >> 24 & 3, (val >> 16 & 0xff) as u8, (val & 15) as usize);
                let all = ((1u16 << self.ncpu) - 1) as u8;
                let targets = match filter {
                    0 => list & all,
                    1 => all & !(1 << cur),
                    2 => 1 << cur,
                    _ => 0,
                };
                for t in 0..self.ncpu {
                    if targets >> t & 1 == 1 {
                        self.cpu[t].sgi_src[id] |= 1 << cur;
                    }
                }
            }
            0xf10..=0xf1f => {
                // CPENDSGIR: clear the given source CPUs
                let first = ((off & 0xf) as usize / 4) * 4;
                for k in 0..4 {
                    self.cpu[cur].sgi_src[first + k] &= !((val >> (8 * k)) as u8);
                }
            }
            0xf20..=0xf2f => {
                let first = ((off & 0xf) as usize / 4) * 4;
                for k in 0..4 {
                    self.cpu[cur].sgi_src[first + k] |= (val >> (8 * k)) as u8;
                }
            }
            _ => {}
        }
    }

    fn cpu_read(&mut self, cur: usize, off: u64) -> u64 {
        match off {
            0x00 => self.cpu[cur].c_ctl as u64,
            0x04 => self.cpu[cur].pmr as u64,
            0x08 => self.cpu[cur].bpr as u64,
            0x0c | 0x20 => match self.highest_pending(cur) {
                // IAR / AIAR: acknowledge
                Some((_, id)) => {
                    let mut ret = id as u64;
                    if id < 16 {
                        // SGI: report (and consume) the lowest source CPU
                        let src = self.cpu[cur].sgi_src[id];
                        let s = src.trailing_zeros();
                        self.cpu[cur].sgi_src[id] &= !(1 << s);
                        ret |= (s as u64) << 10;
                        self.cpu[cur].active |= 1 << id;
                    } else if id < 32 {
                        self.cpu[cur].active |= 1 << id;
                        if self.edge >> id & 1 == 1 {
                            self.cpu[cur].pending &= !(1 << id);
                        }
                    } else {
                        self.s_active |= 1u128 << id;
                        // Clear pending on acknowledge: level SPIs re-assert from their line
                        // latches (pending_eff derives from s_level), while MSI-pulsed SPIs have
                        // no line and are consumed here.
                        self.s_pending &= !(1u128 << id);
                    }
                    self.update(cur);
                    ret
                }
                None => SPURIOUS as u64,
            },
            0x14 => self.running_priority(cur).min(0xff) as u64, // RPR (0xff = idle)
            0x18 | 0x28 => self.highest_pending(cur).map_or(SPURIOUS as u64, |(_, id)| id as u64),
            0x1c => 3,
            0xd0..=0xdf | 0xe0 => 0,
            0xfc => 0x0202_143b,
            _ => 0,
        }
    }

    fn cpu_write(&mut self, cur: usize, off: u64, val: u64) {
        match off {
            0x00 => self.cpu[cur].c_ctl = val as u32 & 0x201,
            0x04 => self.cpu[cur].pmr = val as u32 & 0xff,
            0x08 => self.cpu[cur].bpr = val as u32 & 7,
            0x10 | 0x24 => {
                // EOIR: priority drop + deactivate (EOImode 0)
                let id = (val & 0x3ff) as usize;
                if id < NIRQ && self.cpu[cur].c_ctl & 0x200 == 0 {
                    self.deactivate(cur, id);
                }
            }
            0x1000 => {
                let id = (val & 0x3ff) as usize; // DIR
                if id < NIRQ {
                    self.deactivate(cur, id);
                }
            }
            _ => {}
        }
    }

    fn deactivate(&mut self, cur: usize, id: usize) {
        if id < 32 {
            self.cpu[cur].active &= !(1 << id);
        } else {
            self.s_active &= !(1u128 << id);
        }
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;
    #[test]
    fn gicv3_spi_level_and_lpi_delivery() {
        let mut g = Gic::new(1);
        g.set_v3(0x080a_0000, 0x0808_0000);
        // GICD_CTLR: ARE_NS | ENABLE_G1
        g.write_v3_dist(0, 0x0000, 4, (1 << 4) | 1);
        // enable SPI 48 (word 1 of GICD_ISENABLER)
        g.write_v3_dist(0, 0x0104, 4, 1 << 16);
        // redistributor wake
        g.write_redist(0, 0x0014, 4, 0);
        // ICC: SRE, PMR=0xf0, IGRPEN1=1
        const fn icc(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
            (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
        }
        assert!(g.icc_write(0, icc(3, 0, 12, 12, 5), 7));
        assert!(g.icc_write(0, icc(3, 0, 4, 6, 0), 0xf0));
        assert!(g.icc_write(0, icc(3, 0, 12, 12, 7), 1));
        assert!(!g.irq_line[0]);
        g.set_level(48, true);
        assert!(g.irq_line[0], "level SPI should assert IRQ line");
        assert_eq!(g.icc_iar1(0), Some(48));
        assert!(!g.irq_line[0], "active SPI should deassert line");
        assert!(g.icc_eoir1(0, 48));
        assert!(g.irq_line[0], "level still high re-asserts");
        g.set_level(48, false);
        assert!(!g.irq_line[0]);
        // LPI via ITS MAPD/MAPTI state: inject event
        g.its_events.insert((0x10, 0), 8192);
        g.its_msi_write_dev(0x10, 0);
        assert!(g.irq_line[0], "LPI pending asserts line");
        assert_eq!(g.icc_iar1(0), Some(8192));
        assert!(g.icc_eoir1(0, 8192));
    }
}
