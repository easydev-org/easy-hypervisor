//! TCG `hv` backend for AArch64: [`TcgAarch64`] (the `Hypervisor`), [`TcgVm`], [`TcgVcpu`].
//!
//! The A64 interpreter (`cpu::Aarch64` over `bus::Bus`) executes instructions natively in Rust with
//! a software MMU, GICv2 and generic timer. The VMM's devices (virtio-mmio, PL011) live outside the
//! interpreter's bus: whenever the guest touches an address that is not RAM / GIC / timer, `Bus`
//! records an [`MmioExit`] and returns a bus fault. `TcgVcpu::run_owned` then reports an
//! `OwnedExit::MmioRead`/`MmioWrite` to the shared device dispatch (`Devices::handle_exit`), and
//! on the next `run_owned` it feeds the serviced bytes back into the interpreter's `pending_read`
//! latch (or skips the already-serviced store via `pending_write`).
//!
//! RAM is borrowed zero-copy from the VMM's `GuestMemoryMmap` (the same `Arc<GuestMemoryMmap>` the
//! device model DMAs into), so virtio completions are visible to the guest immediately.
//!
//! AArch64 `virt` interrupts: GICv2 at 0x0800_0000 (distributor + CPU interface); the interpreter
//! drives the architected timer PPIs into the GIC itself, while device SPIs (PL011 = SPI 1,
//! virtio-mmio slot i = SPI 32+i) are applied by [`TcgVm::set_line`] via the shared GIC state.
//!
//! PSCI (HVC) is handled inside the interpreter (`psci::call`); `CPU_ON` writes a start request into
//! the shared per-CPU control block, which the target vCPU picks up at the top of its next
//! `run_owned`.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::bus::{Bus, CpuCtl};
use super::cpu::Aarch64;
use super::gic::Gic;
use super::{Cpu, MAX_CPUS};
use crate::arch::arm_types::ArmRegs;
use crate::hv::{
    Exit, HvError, Hypervisor, MemorySlot, OwnedExit, Vcpu, VcpuDebug, VcpuState, Vm,
    ARM_IRQ_TYPE_PPI, ARM_IRQ_TYPE_SGI, ARM_IRQ_TYPE_SPI,
};

/// GICv2 distributor + CPU interface window on the `virt` machine.
pub const GIC_BASE: u64 = 0x0800_0000;

/// Shared state of one emulated VM.
pub(crate) struct TcgShared {
    pub ram_base: u64,
    pub ram_len: usize,
    pub ncpu: usize,
    /// Pipeline BSP for secondary vCPUs (PSCI CPU_ON).
    pub ctl: Mutex<Vec<CpuCtl>>,
    /// GICv2 state, shared by every vCPU (levels set by devices; CPU interface banked per CPU).
    pub gic: Mutex<Gic>,
    /// Pending SPI levels (GIC id >= 32), re-applied to each vCPU's GIC copy when its GIC is
    /// synced from the shared one.
    pub spi_levels: Mutex<[bool; 128]>,
    /// Board time (generic timer counter) shared by all vCPUs.
    pub mtime: AtomicU64,
    /// PSCI SYSTEM_OFF / RESET observed.
    pub stop: AtomicBool,
    pub reset: AtomicBool,
    /// Host address + length of the guest RAM region (set by `set_memory_slot`).
    pub ram: Mutex<Option<(usize, usize)>>,
    /// ARM pflash devices (firmware CODE/VARS), shared into each vCPU's bus at create_vcpu.
    pub pflash: Mutex<Vec<(u64, std::sync::Arc<std::sync::Mutex<crate::pflash::PFlash>>)>>,
    /// Whether the bus exposes the qemu fw-cfg MMIO device at 0x0902_0000 (UEFI boots need it).
    pub has_fwcfg: AtomicBool,
    /// RAM size + cpu count for the fw_cfg RAM_SIZE / NB_CPUS items (set at first pflash map).
    pub fwcfg_ram: AtomicU64,
    pub fwcfg_cpus: AtomicU32,
    /// Extra fw_cfg files exposed in FILE_DIR (ACPI tables/loader/rsdp for UEFI boots).
    pub fwcfg_files: Mutex<Vec<(String, Vec<u8>)>>,
    /// Names of fw_cfg files that are guest-writable (e.g. `etc/ramfb`). The ArmFwCfg device
    /// records writes into `fwcfg_writes`; the machine run loop consumes them.
    pub fwcfg_writable: Mutex<Vec<String>>,
    /// Last fw_cfg write: (file name, full item bytes after the write).
    pub fwcfg_writes: Arc<Mutex<Option<(String, Vec<u8>)>>>,
    /// GICv3 + ITS mode (sets the shared GIC into v3 layout; VIRT is selected by config/init_gic).
    pub gic_v3: AtomicBool,
}

/// The TCG `Hypervisor`: software emulation, no host hypervisor needed.
#[derive(Default)]
pub struct TcgAarch64;

impl TcgAarch64 {
    pub fn open() -> Result<Self, HvError> {
        Ok(TcgAarch64)
    }
    pub fn open_with_mperf(_mperf_fix: bool) -> Result<Self, HvError> {
        Ok(TcgAarch64)
    }
}

impl Hypervisor for TcgAarch64 {
    fn name(&self) -> &'static str {
        "tcg"
    }
    fn create_vm(&self, mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        // All `MAX_CPUS` control blocks exist so PSCI CPU_ON for any id has a slot.
        let ncpu = MAX_CPUS;
        Ok(Box::new(TcgVm {
            shared: Arc::new(TcgShared {
                ram_base: crate::arch::aarch64::boot::VIRT_RAM_BASE,
                ram_len: mem_bytes as usize,
                ncpu,
                ctl: Mutex::new(vec![CpuCtl::default(); MAX_CPUS]),
                gic: Mutex::new(Gic::new(MAX_CPUS)),
                spi_levels: Mutex::new([false; 128]),
                mtime: AtomicU64::new(0),
                stop: AtomicBool::new(false),
                reset: AtomicBool::new(false),
                ram: Mutex::new(None),
                pflash: Mutex::new(Vec::new()),
                has_fwcfg: AtomicBool::new(false),
                fwcfg_ram: AtomicU64::new(0),
                fwcfg_cpus: AtomicU32::new(1),
                fwcfg_files: Mutex::new(Vec::new()),
                fwcfg_writable: Mutex::new(Vec::new()),
                fwcfg_writes: Arc::new(Mutex::new(None)),
                gic_v3: AtomicBool::new(false),
            }),
            vcpus: AtomicU32::new(0),
        }))
    }
    fn max_vcpus(&self) -> i32 {
        MAX_CPUS as i32
    }
    fn max_vcpu_id(&self) -> i32 {
        MAX_CPUS as i32 - 1
    }
}

/// A TCG emulated VM.
pub struct TcgVm {
    pub(crate) shared: Arc<TcgShared>,
    vcpus: AtomicU32,
}

impl TcgVm {
    /// Drive a device interrupt line: SPIs (`irq_type == SPI`) apply to all CPUs; PPIs/SGIs are
    /// banked and target `vcpu`.
    pub fn set_line(&self, vcpu: u32, irq_type: u32, num: u32, level: bool) -> Result<(), HvError> {
        // `num` is the GIC interrupt ID: SPI n is GIC 32+n (PL011 = 33, virtio slot i = 48+i).
        let gic_id = match irq_type {
            ARM_IRQ_TYPE_SPI => num,
            ARM_IRQ_TYPE_PPI | ARM_IRQ_TYPE_SGI => num,
            _ => return Err(HvError::Backend(format!("bad irq type {irq_type}"))),
        };
        if gic_id >= 128 {
            return Err(HvError::Backend(format!("GIC id {gic_id} out of range")));
        }
        if gic_id >= 32 {
            self.shared.spi_levels.lock().unwrap_or_else(|e| e.into_inner())[gic_id as usize] = level;
        }
        let mut gic = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
        gic.set_line(vcpu as usize, gic_id, level);
        Ok(())
    }

}

impl Vm for TcgVm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        if id as usize >= MAX_CPUS {
            return Err(HvError::Backend(format!("vCPU id {id} > {MAX_CPUS}")));
        }
        let n = self.vcpus.fetch_max(id + 1, Ordering::Relaxed).max(id + 1) as usize;
        // Reserve (parked) CPUs >= 1 until PSCI CPU_ON starts them.
        {
            let mut ctl = self.shared.ctl.lock().unwrap_or_else(|e| e.into_inner());
            for c in ctl.iter_mut().skip(1) {
                c.parked = true;
            }
        }
        let _ = n;
        let sc = self.shared.clone();
        let (ptr, len) = self.shared.ram.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or((0, 0));
        if ptr == 0 || len < self.shared.ram_len {
            return Err(HvError::Backend(
                "tcg: create_vcpu before set_memory_slot (no guest RAM)".into(),
            ));
        }
        // SAFETY: `ptr..ptr+len` is the VMM's `GuestMemoryMmap` backing for the VM's lifetime; the
        // vCPU only executes while the map is alive (it is owned by `MicroVm` alongside this VM).
        let mut bus = unsafe { Bus::with_raw_ram(sc.ram_base, ptr as *mut u8, len, sc.ncpu) };
        if sc.gic_v3.load(Ordering::Relaxed) {
            bus.map_gic_v3(GIC_BASE, crate::arch::aarch64::boot::VIRT_GIC_REDIST, 0x0808_0000);
        } else {
            bus.map_gic(GIC_BASE);
            bus.map_v2m(crate::arch::aarch64::boot::VIRT_GIC_V2M_BASE,
                crate::arch::aarch64::boot::VIRT_GIC_V2M_SPI_BASE,
                crate::arch::aarch64::boot::VIRT_GIC_V2M_NUM_SPIS);
        }
        // ARM pflash (firmware CODE/VARS). Each vCPU gets a wrapper device that forwards to the
        // shared PFlash under its mutex so a flash write from EL3/firmware is visible to all.
        for (base, pf) in sc.pflash.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let p = pf.clone();
            bus.map(*base, 0x400_0000, Box::new(ArmPFlash { pf: p, base: *base }));
        }
        if sc.has_fwcfg.load(Ordering::Relaxed) {
            let files = sc.fwcfg_files.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let writable_names = sc.fwcfg_writable.lock().unwrap_or_else(|e| e.into_inner()).clone();
            bus.map(0x0902_0000, 0x18, Box::new(ArmFwCfg::new(
                sc.fwcfg_ram.load(Ordering::Relaxed),
                sc.fwcfg_cpus.load(Ordering::Relaxed),
                files,
                writable_names,
                sc.fwcfg_writes.clone(),
            )));
        }
        Ok(Box::new(TcgVcpu {
            id: id as usize,
            shared: sc,
            cpu: Aarch64::new(id as usize),
            bus,
            pending_read: None,
            pending_write: None,
            mmio_pending: None,
            exit_buf: vec![0u8; 8],
            exit_info: None,
            ctl: None,
        }))
    }

    fn set_memory_slot(&self, slot: MemorySlot) -> Result<(), HvError> {
        *self.shared.ram.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((slot.userspace_addr as usize, slot.memory_size as usize));
        Ok(())
    }

    fn set_irq_line(&self, gsi: u32, level: bool) -> Result<(), HvError> {
        // AArch64 `virt`: device GSI == GIC SPI number (PL011 = 1, virtio slot i = 32+i).
        self.set_line(0, ARM_IRQ_TYPE_SPI, gsi, level)
    }

    fn set_arm_irq_line(&self, vcpu: u32, irq_type: u32, num: u32, level: bool) -> Result<(), HvError> {
        self.set_line(vcpu, irq_type, num, level)
    }

    fn map_arm_pflash(&self, base: u64, storage: Vec<u8>) -> Result<(), HvError> {
        let pf = crate::pflash::PFlash::new(base, storage);
        self.shared
            .pflash
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((base, std::sync::Arc::new(std::sync::Mutex::new(pf))));
        // UEFI firmware needs fw_cfg for RAM size / CPU count / ACPI.
        if base == 0 {
            self.shared.has_fwcfg.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    fn init_gic(&self, its: bool) -> Result<(), HvError> {
        if its {
            self.shared.gic_v3.store(true, Ordering::Relaxed);
            let mut gic = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
            gic.set_v3(
                crate::arch::aarch64::boot::VIRT_GIC_REDIST,
                0x0808_0000,
            );
        }
        Ok(())
    }

    /// MSI delivery for the arm `virt` machine: the guest programs MSI-X/MSI messages to the
    /// GICv2m setspi-ns frame; the data word is the GIC SPI id (pulsed into the shared GIC).
    fn signal_msi(&self, addr: u64, data: u32) -> Result<(), HvError> {
        let mut gic = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
        if gic.is_v3() {
            gic.its_msi_write(addr, data);
        } else {
            let spi = data & 0x3ff;
            gic.pulse_spi(spi);
        }
        Ok(())
    }

    fn signal_msi_dev(&self, devid: u32, addr: u64, data: u32) -> Result<(), HvError> {
        let mut gic = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
        if gic.is_v3() {
            gic.its_msi_write_dev(devid, data);
        } else {
            let spi = data & 0x3ff;
            gic.pulse_spi(spi);
            let _ = addr;
        }
        Ok(())
    }
    fn arm_fwcfg(&self, ram_size: u64, cpus: u32) -> Result<(), HvError> {
        self.shared.fwcfg_ram.store(ram_size, Ordering::Relaxed);
        self.shared.fwcfg_cpus.store(cpus, Ordering::Relaxed);
        // The GIC only implements the configured vCPUs (GICR_TYPER.LAST on the last frame, and
        // GICD_TYPER.CPUNumber). EDK2's GICv3 driver scans redistributors until LAST.
        self.shared.gic.lock().unwrap_or_else(|e| e.into_inner()).set_ncpu(cpus.max(1) as usize);
        Ok(())
    }
    fn arm_fwcfg_files(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), HvError> {
        let mut g = self.shared.fwcfg_files.lock().unwrap_or_else(|e| e.into_inner());
        g.extend(files);
        Ok(())
    }
    fn arm_fwcfg_writable_files(&self, names: Vec<String>) -> Result<(), HvError> {
        let mut g = self.shared.fwcfg_writable.lock().unwrap_or_else(|e| e.into_inner());
        g.extend(names);
        Ok(())
    }
    fn arm_fwcfg_take_write(&self) -> Option<(String, Vec<u8>)> {
        self.shared.fwcfg_writes.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// One TCG vCPU.
pub struct TcgVcpu {
    id: usize,
    shared: Arc<TcgShared>,
    cpu: Aarch64,
    bus: Bus,
    /// Serviced device read to feed into the interpreter on the next run.
    pending_read: Option<(u64, usize, u64)>,
    /// Already-serviced device write for the instruction the interpreter will retry.
    pending_write: Option<(u64, usize)>,
    /// The device exit whose read data `commit_read` will install as `pending_read`.
    mmio_pending: Option<(u64, usize)>,
    /// Scratch buffer for the borrowed-exit (`Vcpu::run`) path: the device handler writes read
    /// bytes into it; the next `run` consumes it into `pending_read`.
    exit_buf: Vec<u8>,
    /// Address/size/write-kind of the exit currently held in `exit_buf` (borrowed path).
    exit_info: Option<(u64, usize, bool)>,
    ctl: Option<Arc<crate::control::VmContext>>,
}

impl TcgVcpu {
    fn sync_gic_from_shared(&mut self) {
        let mut g = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
        // Merge: the interpreter owns the timer PPI levels; the shared GIC owns device SPIs.
        let spi = self.shared.spi_levels.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (id, &lv) in spi.iter().enumerate() {
            if id >= 32 {
                g.set_level(id as u32, lv);
            }
        }
        self.bus.gic = g.clone();
    }
    fn sync_gic_to_shared(&mut self) {
        let mut g = self.shared.gic.lock().unwrap_or_else(|e| e.into_inner());
        // Keep the shared GIC's SPI state; take this vCPU's PPI/SGI + CPU-interface state.
        let spi = self.shared.spi_levels.lock().unwrap_or_else(|e| e.into_inner()).clone();
        *g = self.bus.gic.clone();
        for (id, &lv) in spi.iter().enumerate() {
            if id >= 32 {
                g.set_level(id as u32, lv);
            }
        }
    }
}

impl VcpuState for TcgVcpu {
    fn get_arm_regs(&mut self) -> Result<ArmRegs, HvError> {
        let mut r = ArmRegs::default();
        for i in 0..31 {
            r.x[i] = self.cpu.reg(i);
        }
        r.sp_el0 = self.cpu.sp();
        r.sp_el1 = self.cpu.sp();
        r.pc = self.cpu.pc();
        r.pstate = self.cpu.pstate();
        Ok(r)
    }
    fn set_arm_regs(&mut self, regs: &ArmRegs) -> Result<(), HvError> {
        for i in 0..31 {
            self.cpu.set_reg(i, regs.x[i]);
        }
        self.cpu.set_sp(regs.sp_el1);
        self.cpu.set_pc(regs.pc);
        self.cpu.set_pstate(regs.pstate);
        Ok(())
    }
    fn vcpu_init(&mut self, _features: &[u32]) -> Result<(), HvError> {
        Ok(())
    }
    fn set_arm_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        let mut ctl = self.shared.ctl.lock().unwrap_or_else(|e| e.into_inner());
        ctl[self.id].parked = state == crate::hv::ARM_MP_STATE_POWER_OFF;
        ctl[self.id].waiting = false;
        Ok(())
    }
    fn get_arm_mp_state(&mut self) -> Result<u32, HvError> {
        let ctl = self.shared.ctl.lock().unwrap_or_else(|e| e.into_inner());
        Ok(if ctl[self.id].parked {
            crate::hv::ARM_MP_STATE_POWER_OFF
        } else {
            crate::hv::ARM_MP_STATE_RUNNABLE
        })
    }
}

impl Vcpu for TcgVcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        // Consume the previous borrowed exit (the device handler has filled `exit_buf` for reads,
        // or the write was already serviced).
        if let Some((addr, size, write)) = self.exit_info.take() {
            if write {
                self.pending_write = Some((addr, size));
            } else {
                let mut v = 0u64;
                for (i, &b) in self.exit_buf.iter().take(size).enumerate() {
                    v |= (b as u64) << (8 * i);
                }
                self.pending_read = Some((addr, size, v));
            }
        }
        match self.run_step()? {
            StepOut::Yield => Ok(Exit::Yield),
            StepOut::Shutdown => Ok(Exit::Shutdown),
            StepOut::MmioRead(addr, size) => {
                for b in self.exit_buf[..size].iter_mut() {
                    *b = 0;
                }
                self.exit_info = Some((addr, size, false));
                Ok(Exit::Io(crate::hv::IoAccess::MmioRead {
                    addr,
                    data: &mut self.exit_buf[..size],
                }))
            }
            StepOut::MmioWrite(addr, size, val) => {
                let bytes = val.to_le_bytes();
                let n = size.min(8);
                self.exit_buf[..n].copy_from_slice(&bytes[..n]);
                self.exit_info = Some((addr, size, true));
                Ok(Exit::Io(crate::hv::IoAccess::MmioWrite {
                    addr,
                    data: &self.exit_buf[..n],
                }))
            }
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        // Flush the borrowed-path exit info if the caller mixed paths.
        if let Some((addr, size, write)) = self.exit_info.take() {
            if write {
                self.pending_write = Some((addr, size));
            } else {
                let mut v = 0u64;
                for (i, &b) in self.exit_buf.iter().take(size).enumerate() {
                    v |= (b as u64) << (8 * i);
                }
                self.pending_read = Some((addr, size, v));
            }
        }
        match self.run_step()? {
            StepOut::Yield => Ok(OwnedExit::Yield),
            StepOut::Shutdown => Ok(OwnedExit::Shutdown),
            StepOut::MmioRead(addr, size) => {
                self.mmio_pending = Some((addr, size));
                Ok(OwnedExit::MmioRead { addr, data: vec![0u8; size] })
            }
            StepOut::MmioWrite(addr, size, val) => {
                self.pending_write = Some((addr, size));
                Ok(OwnedExit::MmioWrite {
                    addr,
                    data: val.to_le_bytes()[..size].to_vec(),
                })
            }
        }
    }

    fn commit_read(&mut self, data: &[u8]) {
        let Some((addr, size)) = self.mmio_pending.take() else { return; };
        let mut v = 0u64;
        for (i, &b) in data.iter().take(size).enumerate() {
            v |= (b as u64) << (8 * i);
        }
        self.pending_read = Some((addr, size, v));
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        Some(VcpuDebug {
            rip: self.cpu.pc(),
            rsp: self.cpu.sp(),
            cr3: 0,
            rflags: self.cpu.pstate(),
            cr2: 0,
        })
    }

    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
    }
}

/// What one `run_step` quantum produced.
enum StepOut {
    Yield,
    Shutdown,
    MmioRead(u64, usize),
    MmioWrite(u64, usize, u64),
}

impl TcgVcpu {
    /// One execution quantum: PSCI start/park handling, GIC/RAM sync, interpreter run, and
    /// translation of the interpreter's stop into the neutral exit shape.
    fn run_step(&mut self) -> Result<StepOut, HvError> {
        // 0) Merge the interpreter bus's control block from the shared one (PSCI CPU_ON executed
        //    by another vCPU writes into the shared block; a parked vCPU picks it up here).
        // 1) PSCI: a CPU_ON start request resets the interpreter to EL1h at the entry point.
        {
            let mut ctl = self.shared.ctl.lock().unwrap_or_else(|e| e.into_inner());
            if self.id == 0 {
                ctl[0].parked = false;
            }
            if ctl[self.id].parked {
                std::thread::sleep(std::time::Duration::from_micros(50));
                return Ok(StepOut::Yield);
            }
            if let Some((pc, ctx)) = ctl[self.id].start.take() {
                self.cpu = Aarch64::new(self.id);
                self.cpu.set_pc(pc);
                self.cpu.set_reg(0, ctx);
                ctl[self.id].parked = false;
                ctl[self.id].waiting = false;
            }
            if std::mem::take(&mut ctl[self.id].flush_tlb) {
                self.cpu.flush_tlb();
            }
            // Reflect the target CPU's state into the interpreter's own bus control block so the
            // CPU's `wfi`/`psci` see it.
            if self.id < self.bus.ctl.len() {
                self.bus.ctl[self.id].parked = ctl[self.id].parked;
                self.bus.ctl[self.id].waiting = ctl[self.id].waiting;
            }
        }
        // 2) Feed pending device-I/O results from the previous exit.
        if let Some((addr, size, val)) = self.pending_read.take() {
            self.bus.pending_read = Some((addr, size, val));
        }
        self.bus.pending_write = self.pending_write.take();
        self.sync_gic_from_shared();
        self.bus.clint.mtime = self.shared.mtime.load(Ordering::Relaxed);

        // 3) Execute a quantum.
        const QUANTUM: u64 = 2048;
        // Diagnostics: EHYP_ARM_PC_RING (in the TCG VMM loop) records the last N sampled quanta
        // (pc, daif, x0, x1, x30) and dumps them when the CPU is stuck in a `b .` self-loop with
        // DAIF masked (a panic/halt loop such as xHalHaltSystem), then exits.
        if crate::envcfg::get("EHYP_ARM_PC_RING").is_some() {
            use std::sync::Mutex;
            static RING: Mutex<Option<std::collections::VecDeque<(u64, u64, u64, u64, u64, u64)>>> = Mutex::new(None);
            static STUCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let pc = self.cpu.pc();
            let daif = self.cpu.daif;
            let mut g = RING.lock().unwrap_or_else(|e| e.into_inner());
            let q = g.get_or_insert_with(|| std::collections::VecDeque::with_capacity(4096));
            if q.len() >= 4096 { q.pop_front(); }
            q.push_back((pc, daif as u64, self.cpu.reg(0), self.cpu.reg(1), self.cpu.reg(30), self.bus.clint.mtime));
            let mut stuck = 0u64;
            if daif & 7 == 7 {
                if let Some(w) = self.cpu.debug_read_va(&mut self.bus, pc) {
                    if w == 0x1400_0000 {
                        stuck = STUCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    }
                }
            }
            if stuck >= 64 {
                eprintln!("[pc-ring] stuck in `b .` at pc={:#x} daif={:#x}; dumping {} ring entries:", pc, daif, q.len());
                for (i, e) in q.iter().enumerate() {
                    eprintln!("[pc-ring] {:4} pc={:#x} daif={:#x} x0={:#x} x1={:#x} x30={:#x} mtime={}", i, e.0, e.1, e.2, e.3, e.4, e.5);
                }
                std::process::exit(0);
            }
        }
        if let Some(n) = crate::envcfg::get("EHYP_ARM_PC_SAMPLE").and_then(|v| v.parse::<u64>().ok()) {
            static NQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let q = NQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n > 0 && q % n == 0 {
                eprintln!("[arm-pc] q={} pc={:#x} sp={:#x} el={} daif={:#x} x0={:#x} x1={:#x} x30={:#x} mtime={}", q, self.cpu.pc(), self.cpu.sp(), self.cpu.el, self.cpu.daif, self.cpu.reg(0), self.cpu.reg(1), self.cpu.reg(30), self.bus.clint.mtime);
                // Diagnostic: EHYP_ARM_DUMP_BUGCHECK=1 — on kernel PCs, locate the kernel base (64 KiB
                // aligned, first word 'MZ' = 0x5a4d) by scanning downwards, then dump KiBugCheckData
                // (RVA 0xdba960) when it changes. Works for bugchecks that never hit the BRK hook.
                if crate::envcfg::flag("EHYP_ARM_DUMP_BUGCHECK") {
                    let pc = self.cpu.pc();
                    if pc >= 0xffff_0000_0000_0000 {
                        let mut kb = pc & !0xffff;
                        let mut found = 0u64;
                        for _ in 0..640 {
                            if self.cpu.debug_read_va(&mut self.bus, kb).map(|w| w & 0xffff == 0x5a4d).unwrap_or(false) {
                                // Validate PE signature: e_lfanew at +0x3c, 'PE\0\0' at kb+e_lfanew.
                                let lfanew = self.cpu.debug_read_va(&mut self.bus, kb + 0x3c).unwrap_or(0) as u64;
                                let pe = self.cpu.debug_read_va(&mut self.bus, kb + lfanew).unwrap_or(0);
                                // validate it is ntoskrnl: KeBugCheckEx at RVA 0x25c740 starts with pacibsp
                                let kbex = self.cpu.debug_read_va(&mut self.bus, kb + 0x25c740).unwrap_or(0);
                                if pe == 0x0000_4550 && kbex == 0xd503_237f { found = kb; break; }
                            }
                            if kb < 0x10000 { break; }
                            kb -= 0x10000;
                        }
                        if found != 0 {
                            let mut vals = Vec::new();
                            for i in 0..10u64 {
                                match self.cpu.debug_read_va(&mut self.bus, found + 0xdba960 + i * 4) {
                                    Some(v) => vals.push(v),
                                    None => break,
                                }
                            }
                            static LAST: std::sync::Mutex<Option<(u64, Vec<u32>)>> = std::sync::Mutex::new(None);
                            let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
                            if g.as_ref().map(|x| &x.1) != Some(&vals) {
                                eprintln!("[bugcheck-data] kbase={:#x} KiBugCheckData={:08x?}", found, vals);
                                // Dump the recent sync-exception ring when a real bugcheck code appears.
                                if vals.len() >= 10 && vals[0] != 0 && vals[0] < 0x1000 {
                                    super::cpu::dump_abort_ring(found);
                                }
                                // For ACPI_BIOS_ERROR (0xA5) dump the buffer pointed to by arg2 (and
                                // arg4 when it looks like a pointer) to see the failing descriptor.
                                if vals.len() >= 10 && vals[0] == 0xa5 {
                                    for (name, lo, hi) in [("arg2", vals[4], vals[5]), ("arg4", vals[8], vals[9])] {
                                        let va = (lo as u64) | ((hi as u64) << 32);
                                        if va >= 0xffff_0000_0000_0000 {
                                            let mut b = Vec::new();
                                            for i in 0..24u64 {
                                                match self.cpu.debug_read_va(&mut self.bus, va + i * 4) {
                                                    Some(v) => b.push(v),
                                                    None => break,
                                                }
                                            }
                                            eprintln!("[bugcheck-data] 0xa5 {} va={:#x} bytes={:08x?}", name, va, b);
                                        }
                                    }
                                }
                                *g = Some((found, vals));
                            }
                        }
                    }
                }
                if crate::envcfg::flag("EHYP_ARM_PC_DUMP") {
                    let pc = self.cpu.pc();
                    let mut words = Vec::new();
                    for i in 0..10u64 {
                        match self.cpu.debug_read_va(&mut self.bus, pc + i * 4) {
                            Some(v) => words.push(v),
                            None => break,
                        }
                    }
                    eprintln!("[arm-pc] code @{:#x}: {:08x?}", pc, words);
                    if let Some(t) = crate::envcfg::get("EHYP_ARM_PC_TRACE_INSN") {
                        // hex list of PCs: dump registers around each hit, with cap
                        static HC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = HC.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 40 && t.split(',').any(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok() == Some(pc)) {
                            eprintln!("[arm-pc] TRACE pc={:#x} x0..7={:x?} x8..15={:x?} x16..21={:x?} x22..27={:x?} sp={:#x} x30={:#x} daif={:#x}", pc,
                                (0..8).map(|r| self.cpu.reg(r)).collect::<Vec<_>>(),
                                (8..16).map(|r| self.cpu.reg(r)).collect::<Vec<_>>(),
                                (16..22).map(|r| self.cpu.reg(r)).collect::<Vec<_>>(),
                                (22..28).map(|r| self.cpu.reg(r)).collect::<Vec<_>>(),
                                self.cpu.sp(), self.cpu.reg(30), self.cpu.daif);
                        }
                    }
                    eprintln!("[arm-pc] regs: x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x} x8={:#x}", self.cpu.reg(2), self.cpu.reg(3), self.cpu.reg(4), self.cpu.reg(5), self.cpu.reg(6), self.cpu.reg(7), self.cpu.reg(8));
                }
            }
        }
        let (ran, stop) = self.cpu.run_tcg(&mut self.bus, QUANTUM);
        self.shared.mtime.store(self.bus.clint.mtime, Ordering::Relaxed);
        self.sync_gic_to_shared();
        // Propagate PSCI side effects from the interpreter's per-CPU control block to the shared
        // one: CPU_ON writes `start` into another CPU's slot, CPU_OFF/WFI set `parked`/`waiting`.
        {
            let mut ctl = self.shared.ctl.lock().unwrap_or_else(|e| e.into_inner());
            for (i, bc) in self.bus.ctl.iter_mut().enumerate() {
                if i >= ctl.len() { break; }
                if let Some(st) = bc.start.take() {
                    ctl[i].start = Some(st);
                }
                if bc.flush_tlb {
                    bc.flush_tlb = false;
                    ctl[i].flush_tlb = true;
                }
            }
            if self.id != 0 && self.bus.ctl[self.id].parked {
                ctl[self.id].parked = true;
            }
            // Mirror shared start requests for other CPUs back to this bus is done at step 1 via
            // `ctl[self.id].start`; for CPU 0's own slot nothing else is needed.
        }

        // 4) A device MMIO fault takes priority: the loop must service it via Devices.
        if let Some(ex) = self.bus.mmio_exit.take() {
            if ex.write {
                return Ok(StepOut::MmioWrite(ex.addr, ex.size, ex.value));
            }
            return Ok(StepOut::MmioRead(ex.addr, ex.size));
        }
        let _ = ran;
        match stop {
            Some(super::Stop::Halt(_code)) => {
                // PSCI SYSTEM_OFF (or SVC halt): the guest powered off.
                self.shared.stop.store(true, Ordering::SeqCst);
                Ok(StepOut::Shutdown)
            }
            Some(super::Stop::Reset) => {
                self.shared.reset.store(true, Ordering::SeqCst);
                Ok(StepOut::Shutdown)
            }
            Some(super::Stop::Fatal(msg)) => {
                tracing::warn!(vcpu = self.id, err = %msg, "TCG guest stopped");
                Ok(StepOut::Shutdown)
            }
            None => {
                // WFI/sleeping or quantum exhausted: yield so the loop can drive device IRQs.
                if self.bus.ctl.get(self.id).map(|c| c.waiting).unwrap_or(false) {
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                Ok(StepOut::Yield)
            }
        }
    }
}

/// ARM `virt` fw_cfg MMIO device (qemu fw-cfg@9020000): 0x00 data (8/16/32/64-bit accesses),
/// 0x08 selector (16-bit big-endian), 0x10 DMA address low, 0x14 DMA address high, 0x18 DMA trigger.
/// AAVMF/EDK2 ArmVirtQemu reads FW_CFG_RAM_SIZE, NB_CPUS, the DTB (FW_CFG_KERNEL_*? no: DTB comes
/// in x0) and ACPI through this interface, and OVMF-style firmware needs the FW_CFG_ID version bits.
struct ArmFwCfg {
    inner: crate::fw_cfg::FwCfg,
    /// Key -> file name for the writable items, plus the shared slot the machine run loop reads.
    writable: Vec<(u16, String)>,
    writes: Arc<Mutex<Option<(String, Vec<u8>)>>>,
}

impl ArmFwCfg {
    fn new(
        ram_size: u64,
        cpus: u32,
        files: Vec<(String, Vec<u8>)>,
        writable_names: Vec<String>,
        writes: Arc<Mutex<Option<(String, Vec<u8>)>>>,
    ) -> Self {
        let mut f = crate::fw_cfg::FwCfg::new();
        f.set_nographic(true);
        f.set_ram_size(ram_size);
        f.set_max_cpus(cpus.max(1));
        f.set_nb_cpus(cpus.max(1));
        let mut writable = Vec::new();
        if crate::envcfg::flag("EHYP_TRACE_FWCFG") {
            for (name, data) in &files {
                eprintln!("[fwcfg] file {} ({} bytes)", name, data.len());
            }
        }
        for (name, data) in files {
            let is_w = writable_names.iter().any(|n| n == &name);
            let key = if is_w { f.add_writable_file(&name, data) } else { f.add_file(&name, data) };
            if is_w {
                writable.push((key, name));
            }
        }
        ArmFwCfg { inner: f, writable, writes }
    }
}

impl super::bus::Device for ArmFwCfg {
    fn read(&mut self, off: u64, size: usize) -> u64 {
        match off {
            0x00..=0x07 => {
                // qemu's fw_cfg data register (DEVICE_BIG_ENDIAN) delivers the item bytes in order
                // for a CPU load; assemble little-endian so a 32-bit load yields the first 4 item
                // bytes in memory order.
                let mut v = 0u64;
                for i in 0..size.min(8) {
                    v |= (self.inner.read_data_keyed() as u64) << (8 * i);
                }
                v
            }
            0x08..=0x0f => (self.inner.cur_key() as u64) << 48,
            0x10..=0x17 => self.inner.read_dma() & 0xffff_ffff,
            0x18..=0x1f => 0,
            _ => 0,
        }
    }
    fn write(&mut self, off: u64, size: usize, val: u64) {
        match off {
            0x00..=0x07 => {
                // Guest -> fw_cfg data (used by QemuRamfbDxe to publish the RAMFB_CONFIG write).
                if self.inner.selected_writable() {
                    for i in 0..size.min(8) {
                        self.inner.write_data((val >> (8 * i)) as u8);
                    }
                    if let Some((key, _)) = self.inner.take_last_write() {
                        if let Some((_, name)) = self.writable.iter().find(|(k, _)| *k == key) {
                            if let Some(bytes) = self.inner.item(key) {
                                *self.writes.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some((name.clone(), bytes.to_vec()));
                            }
                        }
                    }
                }
            }
            0x08..=0x0f => {
                // qemu's fw_cfg MMIO selector is big-endian (DEVICE_BIG_ENDIAN): the guest stores a
                // 16-bit BE key, so on a little-endian bus the bytes arrive swapped (key 0x0019
                // appears as 0x1900). Byte-swap according to the access size.
                let be = match size {
                    1 => val & 0xff,
                    2 => (val as u16).swap_bytes() as u64,
                    4 => (val as u32).swap_bytes() as u64,
                    _ => (val as u64).swap_bytes(),
                };
                if crate::envcfg::flag("EHYP_TRACE_FWCFG") {
                    eprintln!("[fwcfg] select key={:#x}", be & 0xffff);
                }
                self.inner.write_selector((be & 0xffff) as u16);
            }
            0x10..=0x17 => self.inner.write_dma(val & 0xffff_ffff),
            0x18..=0x1f => {}
            _ => {}
        }
    }
}

/// Bus device wrapper: one ARM pflash bank (CFI command set) shared across vCPUs.
struct ArmPFlash {
    pf: std::sync::Arc<std::sync::Mutex<crate::pflash::PFlash>>,
    base: u64,
}

impl super::bus::Device for ArmPFlash {
    fn read(&mut self, off: u64, size: usize) -> u64 {
        let mut buf = [0u8; 8];
        let n = size.min(8);
        if let Ok(pf) = self.pf.lock() {
            pf.read(self.base + off, &mut buf[..n]);
        } else {
            buf[..n].fill(0xFF);
        }
        let mut v = 0u64;
        for (i, &b) in buf[..n].iter().enumerate() {
            v |= (b as u64) << (8 * i);
        }
        v
    }
    fn write(&mut self, off: u64, size: usize, val: u64) {
        let n = size.min(8);
        let bytes = val.to_le_bytes();
        if let Ok(mut pf) = self.pf.lock() {
            pf.write(self.base + off, &bytes[..n]);
        }
    }
}
