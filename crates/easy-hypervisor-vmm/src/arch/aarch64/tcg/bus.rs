//! Physical address space: one RAM region, the interrupt controllers (CLINT/PLIC)
//! and a list of MMIO devices.

use super::gic::Gic;
use std::fmt;

#[derive(Debug, Clone, Copy)]
pub struct BusError(pub u64);

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bus error at {:#x}", self.0)
    }
}

/// One MMIO access that must be serviced by the VMM's device model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioExit {
    pub addr: u64,
    pub size: usize,
    pub write: bool,
    pub value: u64,
}

/// A memory-mapped device. Offsets are relative to the device base.
pub trait Device: Send {
    fn read(&mut self, off: u64, size: usize) -> u64;
    fn write(&mut self, off: u64, size: usize, val: u64);
    /// If the guest asked the machine to power off, return the exit code.
    fn halt_code(&self) -> Option<i32> {
        None
    }
    /// Level of the device's interrupt line.
    fn irq(&mut self) -> bool {
        false
    }
    /// Called after every register write: bus-mastering devices (virtio) access RAM here.
    fn dma(&mut self, _mem: &mut Dma) {}
    /// Called periodically (every few thousand instructions): devices with asynchronous
    /// work (network receive) complete it here.
    fn poll(&mut self, _mem: &mut Dma) {}
    /// The guest asked the machine to reset (reboot).
    fn reset_request(&self) -> bool {
        false
    }
}

/// A device's view of guest RAM for DMA. Accesses outside RAM return `None`.
pub struct Dma<'a> {
    ram: &'a mut [u8],
    base: u64,
}

impl Dma<'_> {
    fn range(&self, addr: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let off = addr.checked_sub(self.base)?;
        let end = off.checked_add(len as u64)?;
        (end <= self.ram.len() as u64).then(|| off as usize..end as usize)
    }
    pub fn read(&self, addr: u64, len: usize) -> Option<&[u8]> {
        Some(&self.ram[self.range(addr, len)?])
    }
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Option<()> {
        let r = self.range(addr, data.len())?;
        self.ram[r].copy_from_slice(data);
        Some(())
    }
    fn rn<const N: usize>(&self, addr: u64) -> Option<[u8; N]> {
        self.read(addr, N)?.try_into().ok()
    }
    pub fn r16(&self, addr: u64) -> Option<u16> {
        self.rn(addr).map(u16::from_le_bytes)
    }
    pub fn r32(&self, addr: u64) -> Option<u32> {
        self.rn(addr).map(u32::from_le_bytes)
    }
    pub fn r64(&self, addr: u64) -> Option<u64> {
        self.rn(addr).map(u64::from_le_bytes)
    }
    pub fn w16(&mut self, addr: u64, v: u16) -> Option<()> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn w32(&mut self, addr: u64, v: u32) -> Option<()> {
        self.write(addr, &v.to_le_bytes())
    }
}

/// Guest RAM: zeroed and aligned to 64 KiB, so that a hypervisor can map it into a VM
/// (host pages are 4, 16 or 64 KiB).
pub struct Ram {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    /// false when the buffer is borrowed from the VMM's `GuestMemoryMmap` (`from_raw`).
    owned: bool,
}

impl Ram {
    const ALIGN: usize = 64 << 10;

    /// Borrow an externally-owned buffer as guest RAM (no copy: the VMM's `GuestMemoryMmap`
    /// and the interpreter see the exact same bytes, so device DMA is visible to the vCPU).
    ///
    /// # Safety
    /// `ptr` must point to `len` writable bytes that outlive the returned `Ram` and are not
    /// mutated concurrently through another pointer while the interpreter runs.
    pub unsafe fn from_raw(ptr: *mut u8, len: usize) -> Ram {
        Ram { ptr: std::ptr::NonNull::new(ptr).unwrap_or(std::ptr::NonNull::dangling()), len, owned: false }
    }

    pub fn new(len: usize) -> Ram {
        if len == 0 {
            return Ram { ptr: std::ptr::NonNull::dangling(), len, owned: true };
        }
        let layout = std::alloc::Layout::from_size_align(len, Self::ALIGN).expect("RAM size");
        // SAFETY: the layout has a non-zero size.
        let p = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = std::ptr::NonNull::new(p).unwrap_or_else(|| std::alloc::handle_alloc_error(layout));
        Ram { ptr, len, owned: true }
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        if self.len != 0 && self.owned {
            // SAFETY: allocated in `Ram::new` with this layout.
            unsafe { std::alloc::dealloc(self.ptr.as_ptr(), std::alloc::Layout::from_size_align_unchecked(self.len, Self::ALIGN)) }
        }
    }
}

impl std::ops::Deref for Ram {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `len` zero-initialised bytes owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl std::ops::DerefMut for Ram {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `&mut self` is unique.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

// SAFETY: `Ram` owns its allocation like a `Vec<u8>`.
unsafe impl Send for Ram {}

struct Mapping {
    base: u64,
    size: u64,
    irq: u32, // PLIC source number, 0 = none
    dev: Box<dyn Device>,
}

/// Cross-CPU requests and state for one CPU (hart / core), kept on the bus so that one CPU
/// can start, interrupt or flush another without owning it.
#[derive(Clone, Default)]
pub struct CpuCtl {
    /// The CPU is powered off / stopped (waiting for `start`).
    pub parked: bool,
    /// Start request: (entry pc, argument).
    pub start: Option<(u64, u64)>,
    /// Another CPU asked for a TLB flush (remote `sfence.vma`, broadcast TLBI).
    pub flush_tlb: bool,
    /// Pending supervisor software interrupt (SBI IPI).
    pub ssip: bool,
    /// The CPU executed WFI and sleeps until an interrupt is pending.
    pub waiting: bool,
}

/// Board time base shared by the generic timer (`CNTPCT_EL0`/`CNTVCT_EL0`) and the
/// per-instruction clock: `mtime` advances one tick per executed instruction (the AArch64
/// interpreter reads `bus.clint.mtime`).
pub struct Clint {
    pub mtime: u64,
}

impl Clint {
    /// Frequency the guest is told `CNTFRQ_EL0` runs at (device-tree `clock-frequency` 10 MHz).
    pub const FREQ: u64 = 10_000_000;
    pub fn new(_harts: usize) -> Self {
        Clint { mtime: 0 }
    }
    pub fn next_deadline(&self) -> u64 {
        u64::MAX
    }
}

pub struct Bus {
    ram_base: u64,
    ram: Ram,
    devs: Vec<Mapping>,
    /// Machine timer + software interrupts. `clint.mtime` is the board's time base
    /// (one tick per executed instruction) and is also used for the ARM generic timer.
    pub clint: Clint,

    /// Number of CPUs, the CPU whose instruction is executing (selects banked GIC state),
    /// and per-CPU cross-CPU control state.
    pub ncpus: usize,
    pub cur_cpu: usize,
    pub ctl: Vec<CpuCtl>,
    /// ARM GICv2 (distributor at `gic_base`, CPU interface at `gic_base + 0x10000`).
    pub gic: Gic,
    gic_base: Option<u64>,
    /// GICv2m MSI frame (qemu virt v2m@8020000): base, first SPI, number of SPIs.
    v2m: Option<(u64, u32, u32)>,
    /// GICv3 info (redist base, redist size, ITS base, ITS size) when mapped.
    gic_v3: Option<(u64, u64, u64, u64)>,
    /// Set when a device asked to power off.
    pub halt: Option<i32>,
    /// Set when the guest asked for a reset (reboot).
    pub reset: bool,
    /// Set by every device access: interrupt lines may have changed, so the CPU should
    /// re-evaluate pending interrupts before its next instruction.
    pub irq_dirty: bool,
    /// Set when the guest accessed an address owned by a VMM device (not RAM/GIC/CLINT): the
    /// interpreter stops with `Stop::Mmio` so the caller can service it through the device model.
    pub mmio_exit: Option<MmioExit>,
    /// A pending device read value to return on the next access to `addr` (re-execution after
    /// the VMM serviced the exit).
    pub pending_read: Option<(u64, usize, u64)>,
    /// A device write that the VMM already serviced: the re-executed store is dropped.
    pub pending_write: Option<(u64, usize)>,
    /// Host stdin is connected: idle loops (WFI) should really sleep.
    pub interactive: bool,
    /// External events can arrive at any time (network): idle in real time, never skip ahead.
    pub realtime_idle: bool,
}

impl Bus {
    pub fn new(ram_base: u64, ram_size: usize) -> Self {
        Self::with_cpus(ram_base, ram_size, 1)
    }

    pub fn with_cpus(ram_base: u64, ram_size: usize, ncpus: usize) -> Self {
        Bus {
            ram_base,
            ram: Ram::new(ram_size),
            devs: Vec::new(),
            clint: Clint::new(ncpus),
            ncpus,
            cur_cpu: 0,
            ctl: vec![CpuCtl::default(); ncpus],
            gic: Gic::new(ncpus),
            gic_base: None,
            v2m: None,
            gic_v3: None,
            halt: None,
            reset: false,
            irq_dirty: false,
            mmio_exit: None,
            pending_read: None,
            pending_write: None,
            interactive: false,
            realtime_idle: false,
        }
    }

    /// Board-clock ticks that `n` instructions of one CPU are worth: with several CPUs
    /// taking turns, each CPU's instructions count for `1/ncpus` tick so that simulated
    /// time per instruction does not depend on the CPU count.
    #[inline(always)]
    pub fn ticks(&self, n: u64) -> u64 {
        if self.ncpus == 1 { n } else { n.div_ceil(self.ncpus as u64) }
    }

    /// Bus over externally owned guest RAM (the VMM's `GuestMemoryMmap` backing).
    ///
    /// # Safety
    /// See [`Ram::from_raw`].
    pub unsafe fn with_raw_ram(ram_base: u64, ptr: *mut u8, len: usize, ncpus: usize) -> Self {
        let mut b = Self::with_cpus(ram_base, 0, ncpus);
        b.ram = Ram::from_raw(ptr, len);
        b
    }

    pub fn ram_base(&self) -> u64 {
        self.ram_base
    }

    pub fn ram_size(&self) -> u64 {
        self.ram.len() as u64
    }

    pub fn map(&mut self, base: u64, size: u64, dev: Box<dyn Device>) {
        self.map_irq(base, size, 0, dev);
    }

    /// Map a device whose interrupt line is wired to PLIC source `irq`.
    pub fn map_irq(&mut self, base: u64, size: u64, irq: u32, dev: Box<dyn Device>) {
        self.devs.push(Mapping { base, size, irq, dev });
    }

    pub fn map_gic(&mut self, base: u64) {
        self.gic_base = Some(base);
    }

    /// Map the GICv2m MSI frame at `base`: reads return MSI_TYPER (SPI base/count) and MSI_IIDR;
    /// a write to `base + 0x40` (setspi-ns) pulses the addressed SPI in the GIC.
    pub fn map_v2m(&mut self, base: u64, spi_base: u32, num_spis: u32) {
        self.v2m = Some((base, spi_base, num_spis));
    }

    /// Switch the mapped GIC to GICv3: distributor at `dist_base` (64 KiB), redistributors at
    /// `redist_base` (stride 128 KiB each), ITS at `its_base` (64 KiB).
    pub fn map_gic_v3(&mut self, dist_base: u64, redist_base: u64, its_base: u64) {
        self.gic.set_v3(redist_base, its_base);
        self.gic_base = Some(dist_base);
        self.gic_v3 = Some((redist_base, 0x2_0000, its_base, 0x1_0000));
    }

    /// Copy a blob into RAM (used by the image loader).
    pub fn load(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        let end = addr.checked_add(data.len() as u64);
        match (addr.checked_sub(self.ram_base), end) {
            (Some(off), Some(end)) if end <= self.ram_base + self.ram_size() => {
                let off = off as usize;
                self.ram[off..off + data.len()].copy_from_slice(data);
                Ok(())
            }
            _ => Err(format!(
                "segment {:#x}..{:#x} does not fit in RAM ({:#x}..{:#x})",
                addr,
                addr.wrapping_add(data.len() as u64),
                self.ram_base,
                self.ram_base + self.ram_size()
            )),
        }
    }

    /// Start of guest RAM in host memory (for mapping it into a hardware VM).
    pub fn ram_ptr(&mut self) -> *mut u8 {
        self.ram.ptr.as_ptr()
    }

    /// Guest RAM as a byte slice (fast paths that already know an address is RAM).
    #[inline]
    pub fn ram(&self) -> &[u8] {
        &self.ram
    }

    /// Offset into `ram()` of `size` bytes at physical `addr`, if they are all RAM.
    #[inline]
    pub fn ram_off(&self, addr: u64, size: usize) -> Option<usize> {
        let off = addr.wrapping_sub(self.ram_base);
        if off < self.ram.len() as u64 && off + size as u64 <= self.ram.len() as u64 {
            Some(off as usize)
        } else {
            None
        }
    }

    /// Guest RAM bytes at `addr` (None if not entirely inside RAM).
    pub fn guest_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = self.ram_off(addr, len)?;
        Some(&self.ram[off..off + len])
    }

    pub fn guest_bytes_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let off = self.ram_off(addr, len)?;
        Some(&mut self.ram[off..off + len])
    }

    #[inline(always)]
    pub fn read(&mut self, addr: u64, size: usize) -> Result<u64, BusError> {
        debug_assert!(matches!(size, 1 | 2 | 4 | 8));
        // QEMU softmmu fast path: RAM hit = one bounds check + one unaligned load.
        let off = addr.wrapping_sub(self.ram_base) as usize;
        if off < self.ram.len() && off + size <= self.ram.len() {
            // SAFETY: the bounds check above guarantees the read stays in the RAM slice.
            let p = unsafe { self.ram.as_ptr().add(off) };
            let v = match size {
                1 => (unsafe { *p }) as u64,
                2 => (unsafe { std::ptr::read_unaligned(p as *const u16) }) as u64,
                4 => (unsafe { std::ptr::read_unaligned(p as *const u32) }) as u64,
                _ => unsafe { std::ptr::read_unaligned(p as *const u64) },
            };
            return Ok(u64::from_le(v));
        }
        self.read_slow(addr, size)
    }

    #[cold]
    #[inline(never)]
    fn read_slow(&mut self, addr: u64, size: usize) -> Result<u64, BusError> {
        if let Some((pa, sz, v)) = self.pending_read {
            if pa == addr && sz == size {
                self.pending_read = None;
                return Ok(v & (if size == 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }));
            }
        }
        if let Ok(v) = self.mmio_read(addr, size) {
            return Ok(v);
        }
        // Not a local device: surface the access to the VMM device model.
        self.mmio_exit = Some(MmioExit { addr, size, write: false, value: 0 });
        Err(BusError(addr))
    }

    #[inline(always)]
    pub fn write(&mut self, addr: u64, size: usize, val: u64) -> Result<(), BusError> {
        debug_assert!(matches!(size, 1 | 2 | 4 | 8));
        let off = addr.wrapping_sub(self.ram_base) as usize;
        if off < self.ram.len() && off + size <= self.ram.len() {
            // SAFETY: the bounds check above guarantees the write stays in the RAM slice.
            let p = unsafe { self.ram.as_mut_ptr().add(off) };
            match size {
                1 => unsafe { *p = val as u8 },
                2 => unsafe { std::ptr::write_unaligned(p as *mut u16, (val as u16).to_le()) },
                4 => unsafe { std::ptr::write_unaligned(p as *mut u32, (val as u32).to_le()) },
                _ => unsafe { std::ptr::write_unaligned(p as *mut u64, val.to_le()) },
            }
            return Ok(());
        }
        self.write_slow(addr, size, val)
    }

    #[cold]
    #[inline(never)]
    fn write_slow(&mut self, addr: u64, size: usize, val: u64) -> Result<(), BusError> {
        if let Some((pa, sz)) = self.pending_write {
            if pa == addr && sz == size {
                self.pending_write = None;
                return Ok(());
            }
        }
        if self.mmio_write(addr, size, val).is_ok() {
            return Ok(());
        }
        self.mmio_exit = Some(MmioExit { addr, size, write: true, value: val });
        Err(BusError(addr))
    }

    fn mmio_read(&mut self, addr: u64, size: usize) -> Result<u64, BusError> {
        self.irq_dirty = true;
        if let Some((rb, rsz, ib, isz)) = self.gic_v3 {
            if let Some(b) = self.gic_base.filter(|&b| addr >= b && addr < b + 0x1_0000) {
                let v = self.gic.read_v3_dist(self.cur_cpu, addr - b);
                return Ok(v);
            }
            if addr >= rb && addr < rb + rsz * self.ncpus as u64 {
                let cpu = ((addr - rb) / rsz) as usize;
                let off = (addr - rb) % rsz;
                let v = self.gic.read_redist(cpu, off);
                return Ok(v);
            }
            if addr >= ib && addr < ib + isz {
                let v = self.gic.read_its(addr - ib);
                return Ok(v);
            }
        }
        if let Some(b) = self.gic_base.filter(|&b| addr >= b && addr < b + 0x2_0000) {
            let off = addr - b;
            let v = self.gic.read(self.cur_cpu, off, size);
            return Ok(v);
        }
        if let Some((base, spi_base, num_spis)) = self.v2m.filter(|&(b, _, _)| addr >= b && addr < b + 0x1000) {
            let off = addr - base;
            return Ok(match off {
                // MSI_TYPER: [25:16] SPI base, [9:0] number of SPIs.
                0x008 => ((spi_base as u64 & 0x3ff) << 16) | (num_spis as u64 & 0x3ff),
                0xfcc => 0, // MSI_IIDR
                _ => 0,
            });
        }
        let k = self.devs.iter().position(|m| addr >= m.base && addr < m.base + m.size).ok_or(BusError(addr))?;
        let m = &mut self.devs[k];
        let v = m.dev.read(addr - m.base, size);
        if m.irq != 0 {
            self.poll_irqs();
        }
        Ok(v)
    }

    fn mmio_write(&mut self, addr: u64, size: usize, val: u64) -> Result<(), BusError> {
        self.irq_dirty = true;
        if let Some((rb, rsz, ib, isz)) = self.gic_v3 {
            if let Some(b) = self.gic_base.filter(|&b| addr >= b && addr < b + 0x1_0000) {
                if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") {
                    let off = addr - b;
                    if off == 0x0 || off == 0x100 || off == 0x180 {
                        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 200 { eprintln!("[gic-d] WR off={:#x} size={} val={:#x} pc={:#x}", off, size, val, crate::arch::aarch64::tcg::cpu::LAST_PC.load(std::sync::atomic::Ordering::Relaxed)); }
                    }
                }
                self.gic.write_v3_dist(self.cur_cpu, addr - b, size, val);
                return Ok(());
            }
            if addr >= rb && addr < rb + rsz * self.ncpus as u64 {
                let cpu = ((addr - rb) / rsz) as usize;
                let off = (addr - rb) % rsz;
                if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") && (off & 0xffff) < 0x1000 && size == 4 {
                    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n < 400 && (off == 0x14 || (off >= 0x10000 && (off - 0x10000) <= 0x200)) {
                        eprintln!("[gic-rd] WR cpu={} off={:#x} size={} val={:#x} pc={:#x}", cpu, off, size, val, crate::arch::aarch64::tcg::cpu::LAST_PC.load(std::sync::atomic::Ordering::Relaxed));
                    }
                }
                self.gic.write_redist(cpu, off, size, val);
                return Ok(());
            }
            if addr >= ib && addr < ib + isz {
                let base = self.ram_base;
                let ram: &[u8] = &self.ram;
                self.gic.write_its(addr - ib, size, val, ram, base);
                return Ok(());
            }
        }
        if let Some(b) = self.gic_base.filter(|&b| addr >= b && addr < b + 0x2_0000) {
            let off = addr - b;
            self.gic.write(self.cur_cpu, off, size, val);
            return Ok(());
        }
        if let Some((base, spi_base, num_spis)) = self.v2m.filter(|&(b, _, _)| addr >= b && addr < b + 0x1000) {
            let off = addr - base;
            if off == 0x040 {
                // MSI_SETSPI_NS: value is the GIC interrupt ID (SPI number).
                let spi = (val & 0xffff_ffff) as u32;
                if spi >= spi_base && spi < spi_base + num_spis {
                    self.gic.pulse_spi(spi);
                    self.irq_dirty = true;
                }
            }
            return Ok(());
        }
        let k = self.devs.iter().position(|m| addr >= m.base && addr < m.base + m.size).ok_or(BusError(addr))?;
        let m = &mut self.devs[k];
        m.dev.write(addr - m.base, size, val);
        m.dev.dma(&mut Dma { ram: &mut self.ram, base: self.ram_base });
        if let Some(c) = m.dev.halt_code() {
            self.halt = Some(c);
        }
        if m.dev.reset_request() {
            self.reset = true;
        }
        if m.irq != 0 {
            self.poll_irqs();
        }
        Ok(())
    }

    /// Sample every device interrupt line into the PLIC.
    pub fn poll_irqs(&mut self) {
        if self.gic_base.is_none() {
            return;
        }
        for m in &mut self.devs {
            m.dev.poll(&mut Dma { ram: &mut self.ram, base: self.ram_base });
        }
    }

    /// Map a device whose interrupt line is wired to GIC SPI `irq` (32..).
    pub fn map_gic_irq(&mut self, base: u64, size: u64, irq: u32, dev: Box<dyn Device>) {
        self.map_irq(base, size, irq, dev);
    }

    /// Called when the CPU has nothing to do (WFI with no interrupt pending):
    /// jump the clock to the next timer deadline (CLINT `mtimecmp` or the CPU's own
    /// `deadline`, e.g. Sstc `stimecmp`) instead of spinning. With a real console
    /// attached, time advances in small real-time steps so typing is noticed.
    pub fn idle(&mut self, deadline: u64) {
        let c = &mut self.clint;
        let next = c.next_deadline().min(deadline);
        if self.interactive || self.realtime_idle {
            std::thread::sleep(std::time::Duration::from_micros(500));
            c.mtime += 5_000;
            if next > c.mtime && next - c.mtime < 5_000 {
                c.mtime = next;
            }
        } else if next != u64::MAX && next > c.mtime {
            c.mtime = next;
        } else {
            c.mtime += 1_000;
        }
        self.poll_irqs();
    }

    /// Legacy accessor (kept for API compatibility).
    pub fn halted(&self) -> Option<i32> {
        self.halt
    }
}

