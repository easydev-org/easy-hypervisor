//! TCG `hv` backend for x86_64 guests: [`TcgX86`] (Hypervisor), [`TcgX86Vm`], [`TcgX86Vcpu`].
//!
//! Guest RAM is borrowed zero-copy from the VMM's `GuestMemoryMmap`. Instructions run in the
//! software interpreter (`cpu::X86Cpu` + `exec::Exec`) against that RAM; PIO and MMIO accesses are
//! reported as `Exit::Io` and serviced by the shared `Devices` model. The local APIC is the same
//! userspace xAPIC model HVF uses; the machine runs the userspace PIC/IOAPIC/PIT (`split_irqchip`).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use super::cpu::{Bus, IoReq, PendingIo, Stop, X86Cpu};
use super::exec::{Exec, StepDone};
use crate::arch::x86_64::platform::lapic::{BootState, Ipi};
use crate::arch::x86_64::regs::{Fpu, LapicState, Msrs, Regs, Sregs};
use crate::hv::{
    CpuidEntry, Exit, HvError, Hypervisor, IoAccess, IrqchipConfig, MemorySlot,
    OwnedExit, Vcpu, VcpuDebug, VcpuState, Vm, X86VcpuState,
};

const MAX_CPUS: usize = 8;

pub(crate) struct TcgX86Shared {
    pub ram_len: usize,
    pub ram: Mutex<Option<(usize, usize)>>,
    pub lapics: Mutex<Vec<Arc<Mutex<crate::arch::x86_64::platform::lapic::Lapic>>>>,
    pub vcpus: Mutex<Vec<(u32, Arc<Mutex<X86Cpu>>)>>,
    pub tsc_khz: u32,
    /// The CPUID table installed by the BSP (`set_cpuid`). A new vCPU (AP) starts with a copy of
    /// it: KVM materializes a vCPU's CPUID from KVM_SET_CPUID2 per fd, but here the AP's CPUID
    /// table was empty until its own set_cpuid arrived -> the Linux AP trampoline's verify_cpu
    /// ran CPUID 1 and got EAX=0 -> "no_longmode" -> CPU1 never reported alive.
    pub cpuid: Mutex<Vec<CpuidEntry>>,
}

/// The TCG x86 `Hypervisor`.
#[derive(Default)]
pub struct TcgX86;

impl TcgX86 {
    pub fn open() -> Result<Self, HvError> {
        Ok(TcgX86)
    }
}

impl Hypervisor for TcgX86 {
    fn name(&self) -> &'static str {
        "tcg"
    }
    fn create_vm(&self, mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        Ok(Box::new(TcgX86Vm {
            shared: Arc::new(TcgX86Shared {
                ram_len: mem_bytes as usize,
                ram: Mutex::new(None),
                lapics: Mutex::new(Vec::new()),
                vcpus: Mutex::new(Vec::new()),
                tsc_khz: 2_000_000,
                cpuid: Mutex::new(Vec::new()),
            }),
            ncpu: AtomicU32::new(1),
        }))
    }
    fn max_vcpus(&self) -> i32 {
        MAX_CPUS as i32
    }
    fn max_vcpu_id(&self) -> i32 {
        MAX_CPUS as i32 - 1
    }
    fn supported_cpuid(&self) -> Result<Vec<CpuidEntry>, HvError> {
        Ok(default_host_cpuid())
    }
    fn msr_index_list(&self) -> Vec<u32> {
        X86Cpu::msr_index_list()
    }
    fn wants_xapic(&self) -> bool {
        true
    }
}

/// A synthetic host CPUID table (Skylake-like) used as the "host supported" input for the closed
/// CPU model builder. It advertises only features this interpreter implements (no AVX-512, no
/// x2APIC, no TSC-deadline, no RDTSCP, no VMX).
fn default_host_cpuid() -> Vec<CpuidEntry> {
    let ent = |f: u32, i: u32, eax: u32, ebx: u32, ecx: u32, edx: u32| {
        let mut e = CpuidEntry::default();
        e.function = f;
        e.index = i;
        if matches!(f, 4 | 7 | 0xb | 0xd | 0x1f) {
            e.flags = 1;
        }
        e.eax = eax;
        e.ebx = ebx;
        e.ecx = ecx;
        e.edx = edx;
        e
    };
    let mut v = vec![
        ent(0x0, 0, 0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69),
        // Leaf 1: SSE/SSE2, PAE, APIC, TSC, CMOV, FXSR; no x2APIC(21), no TSC-deadline(24), no AVX(28)
        ent(0x1, 0, 0x0005_06e3, 0x0000_0800, 0x8400_2001, 0x078b_fbff),
        ent(0x2, 0, 1, 0, 0, 0xff),
        ent(0x4, 0, 0x0000_0121, 0x01c0_003f, 0x0000_003f, 1),
        ent(0x4, 1, 0x0000_0122, 0x01c0_003f, 0x0000_003f, 1),
        ent(0x4, 2, 0x0000_0143, 0x03c0_003f, 0x0000_0fff, 1),
        ent(0x4, 3, 0x0000_0163, 0x03c0_003f, 0x0000_3fff, 6),
        ent(0x5, 0, 0, 0, 0, 0),
        ent(0x6, 0, 0x04, 0, 0, 0),
        // Leaf 7: FSGSBASE/BMI1/AVX2... none: only basic features (no AVX/AVX2, no SMEP/SMAP, no INVPCID)
        ent(0x7, 0, 0, 0x0000_0000, 0, 0),
        ent(0x7, 1, 0, 0, 0, 0),
        ent(0xa, 0, 0, 0, 0, 0),
        ent(0xb, 0, 0, 1, 0x100, 0),
        ent(0xb, 1, 0, 1, 0x201, 0),
        ent(0xb, 2, 0, 0, 0, 0),
        // Leaf 0xD: XSAVE is supported for x87 + SSE only (XCR0 = 0x3, 0x340 bytes). No AVX:
        // leaf 1 ECX[28]=0, so Linux never enables YMM state; advertising a self-consistent
        // XSAVE layout here (matching what XCR0 actually allows) is required because the kernel
        // sizes task_struct's FPU area and its XSAVE copies from CPUID 0xD (0x240 bytes) — an
        // inconsistent "leaf 1 XSAVE=0 but leaf 0xD present" made it copy 0x240 bytes into an
        // 0xf80 task_struct and zero the adjacent task's `stack` (the kthread NULL-deref bug).
        ent(0xd, 0, 0x3, 0x340, 0x340, 0),
        ent(0xd, 1, 0x7, 0x340, 0, 0),
        ent(0xd, 2, 0x100, 0x240, 0, 0),
        ent(0xd, 3, 0, 0, 0, 0),
        ent(0x15, 0, 1, 2000, 1_000_000, 0),
        ent(0x16, 0, 2000, 2000, 100, 0),
        ent(0x8000_0000, 0, 0x8000_0008, 0, 0, 0),
        // 0x80000001: no NX? NX is bit 20 EDX; enable NX so kernel can use it (PE handles via CR4.OSXSAVE? no: EFER)
        ent(0x8000_0001, 0, 0x0005_06e3, 0, 0x0000_0121, 0x2810_0800),
        ent(0x8000_0007, 0, 0, 0, 0, 0),
        ent(0x8000_0008, 0, 0x3024, 0, 0, 0),
        // No KVM paravirt leaves: the interpreter has no kvmclock/steal-time, so the guest uses
        // the emulated TSC/LAPIC timer instead.
    ];
    v.sort_by_key(|e| (e.function, e.index));
    v.dedup_by_key(|e| (e.function, e.index));
    v
}

pub struct TcgX86Vm {
    shared: Arc<TcgX86Shared>,
    ncpu: AtomicU32,
}

impl Vm for TcgX86Vm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        if id as usize >= MAX_CPUS {
            return Err(HvError::Backend(format!("tcg-x86: vCPU id {id} > {MAX_CPUS}")));
        }
        self.ncpu.fetch_max(id + 1, Ordering::Relaxed);
        let (ptr, len) = self.shared.ram.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or((0, 0));
        if ptr == 0 || len < self.shared.ram_len {
            return Err(HvError::Backend("tcg-x86: create_vcpu before set_memory_slot".into()));
        }
        {
            let mut l = self.shared.lapics.lock().unwrap_or_else(|e| e.into_inner());
            while l.len() <= id as usize {
                let n = l.len();
                l.push(Arc::new(Mutex::new(crate::arch::x86_64::platform::lapic::Lapic::new(
                    n as u8,
                    n == 0,
                ))));
            }
        }
        let mut new_cpu = X86Cpu::new(id, self.shared.tsc_khz);
        new_cpu.cpuid = self.shared.cpuid.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
            eprintln!("[x86-tcg] create_vcpu id={id} inherited cpuid entries={}", new_cpu.cpuid.len());
        }
        let cpu = Arc::new(Mutex::new(new_cpu));
        {
            let mut vc = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner());
            vc.retain(|(vid, _)| *vid != id);
            vc.push((id, cpu.clone()));
        }
        let bus = Bus::new(ptr as *mut u8, len);
        Ok(Box::new(TcgX86Vcpu {
            id,
            shared: self.shared.clone(),
            cpu,
            bus,
            pending_io: PendingIo::None,
            exit_buf: vec![0u8; 16],
            exit_info: None,
            ctl: None,
            cpuid_table: Vec::new(),
            halted: false,
        }))
    }

    fn set_memory_slot(&self, slot: MemorySlot) -> Result<(), HvError> {
        *self.shared.ram.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((slot.userspace_addr as usize, slot.memory_size as usize));
        Ok(())
    }

    fn set_irq_line(&self, _gsi: u32, _level: bool) -> Result<(), HvError> {
        Ok(())
    }

    fn signal_msi(&self, addr: u64, data: u32) -> Result<(), HvError> {
        let vector = (data & 0xff) as u8;
        if vector < 16 {
            return Ok(());
        }
        let dest = ((addr >> 12) & 0xff) as u8;
        let trigger = (data >> 15) & 1 != 0;
        // Raise the vector in the IRR of the *CPU's own* LAPIC (the one `X86Cpu::try_interrupt`
        // reads). `shared.lapics` is only a mirror used for vCPU bookkeeping; a separate copy
        // here would silently drop every MSI (PIT/PIC/IOAPIC timer ticks included).
        let vc = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (_, c) in vc.iter() {
            let mut cpu = c.lock().unwrap_or_else(|e| e.into_inner());
            if cpu.lapic.id == dest {
                cpu.lapic.set_irr(vector, trigger);
                // When the guest runs in PIC/8259 mode (`acpi=off` / "No local APIC present") the
                // kernel never enables the LAPIC (SVR bit 8 stays 0), but `Devices::advance_pit`
                // and the PIC path still deliver every PIC vector through `signal_msi` into the
                // LAPIC IRR. `Lapic::pending_vector()` returns None while SVR is disabled, so a
                // halted vCPU was never woken again (guest stuck at `rip=0xffffffff81e96aeb`,
                // irr[1]=0x10000, svr=0xff). Enable the software APIC delivery path for MSI-raised
                // vectors: PIC-mode Linux has already set IF and will take the vector via
                // `try_interrupt` -> `pending_vector()`.
                if !cpu.lapic.svr_enabled() {
                    cpu.lapic.enable_pic_mode();
                }
            }
        }
        Ok(())
    }

    fn init_irqchip(&self, _cfg: &IrqchipConfig) -> Result<(), HvError> {
        Ok(())
    }
    fn tsc_deadline_timer(&self) -> bool {
        false
    }
    fn requires_userspace_irqchip(&self) -> bool {
        true
    }
    fn guest_clock_ns(&self) -> Option<u64> {
        Some(now_ns())
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub struct TcgX86Vcpu {
    id: u32,
    shared: Arc<TcgX86Shared>,
    cpu: Arc<Mutex<X86Cpu>>,
    bus: Bus,
    pending_io: PendingIo,
    exit_buf: Vec<u8>,
    exit_info: Option<(u64, usize, bool, usize)>,
    ctl: Option<Arc<crate::control::VmContext>>,
    cpuid_table: Vec<CpuidEntry>,
    halted: bool,
}

impl TcgX86Vcpu {
    fn deliver_ipi(&self, ipi: Ipi) {
        // Deliver into each target vCPU's own `X86Cpu::lapic` (the copy `try_interrupt` reads).
        let vc = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (_, c) in vc.iter() {
            let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
            let hit = match ipi.shorthand {
                1 => g.lapic.id == self.id as u8,
                2 => true,
                3 => g.lapic.id != self.id as u8,
                _ => g.lapic.id == ipi.dest,
            };
            if !hit {
                continue;
            }
            if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && ipi.delivery >= 4 {
                eprintln!("[x86-tcg] IPI from vcpu {} -> lapic {} delivery={} vec={:#x} level={} shorthand={} boot_state={:?}",
                    self.id, g.lapic.id, ipi.delivery, ipi.vector, ipi.level, ipi.shorthand, g.boot_state);
            }
            match ipi.delivery {
                0 | 1 => g.lapic.set_irr(ipi.vector, false),
                4 => g.nmi_pending = true,
                5 => {
                    if ipi.level {
                        g.boot_state = BootState::WaitForSipi;
                        g.start_eip = 0;
                        // Reset the target vCPU to its reset vector state.
                        g.rip = 0xfff0;
                        g.cs.base = 0xffff_0000;
                        g.cs.attr = 0x9b;
                        g.cs_sel = 0xf000;
                        g.cr0 = 0x6000_0010;
                        g.efer = 0;
                        g.rflags = 2;
                    }
                }
                6 => {
                    let eip = (ipi.vector as u64) << 12;
                    g.boot_state = BootState::Running;
                    g.start_eip = eip;
                    g.rip = 0;
                    g.cs.base = eip;
                    g.cs.attr = 0x9b; // 16-bit real mode code
                    g.cs_sel = ((ipi.vector as u16) << 8) & 0xffff;
                    g.cr0 &= !(crate::arch::x86_64::tcg::cpu::CR0_PE | crate::arch::x86_64::tcg::cpu::CR0_PG);
                    g.efer &= !(crate::arch::x86_64::tcg::cpu::EFER_LME | crate::arch::x86_64::tcg::cpu::EFER_LMA);
                    g.rflags = 2;
                }
                _ => {}
            }
        }
    }

    fn run_step(&mut self) -> Result<Option<Exit<'_>>, HvError> {
        // Apply previous serviced I/O.
        let pending = std::mem::replace(&mut self.pending_io, PendingIo::None);
        self.bus.pending = pending;
        self.bus.serviced = pending != PendingIo::None;
        self.bus.req = None;
        let mut cpu = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        if cpu.boot_state == BootState::WaitForSipi && self.id != 0 {
            drop(cpu);
            std::thread::sleep(std::time::Duration::from_millis(1));
            return Ok(Some(Exit::Yield));
        }
        let now = now_ns();
        // HLT wake: if halted and an interrupt is deliverable (IF set), continue.
        if cpu.halted {
            if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                static N: AtomicU32 = AtomicU32::new(0);
                if N.fetch_add(1, Ordering::Relaxed) < 30 {
                    eprintln!("[x86-tcg] halted: rflags={:#x} if={} lapic_svr={:#x} pending={:?} tpr={:#x} isr={:?} irr={:?} rip={:#x}",
                        cpu.rflags, cpu.rflags & crate::arch::x86_64::tcg::cpu::IF != 0,
                        cpu.lapic.svr(), cpu.lapic.pending_vector(), cpu.lapic.tpr(), cpu.lapic.isr(), cpu.lapic.irr(), cpu.rip);
                }
            }
            let if_set = cpu.rflags & crate::arch::x86_64::tcg::cpu::IF != 0;
            cpu.lapic.advance_timer(now);
            if !(if_set && cpu.lapic.pending_vector().is_some()) && !cpu.nmi_pending {
                drop(cpu);
                std::thread::sleep(std::time::Duration::from_millis(1));
                return Ok(Some(Exit::Yield));
            }
            cpu.halted = false;
            cpu.mp_state = crate::hv::MP_STATE_RUNNABLE;
        }
        cpu.bus_req_take();
        // Execute a budget of instructions or until an exit condition.
        let mut steps = 0u32;
        let result: Result<Option<Exit<'_>>, Stop> = loop {
            if steps >= 1024 {
                let mut rflags = cpu.rflags;
                if cpu.inhibit_irq {
                    rflags &= !0;
                    cpu.inhibit_irq = false;
                }
                let _ = rflags;
                let _ = &mut rflags;
                break Ok(None);
            }
            let done = {
                let mut ex = Exec::new(&mut cpu, &mut self.bus, now);
                ex.step()
            };
            steps += 1;
            match done {
                Ok(StepDone::Done) => {
                    // Check for a serviced I/O in this instruction (replay path): the Bus returns
                    // Stop::Io only via Err; a successful instruction may still have issued IPI.
                    continue;
                }
                Ok(StepDone::Halt) => {
                    // HLT exit: mark halted, return Hlt so the loop can run devices, then yield.
                    self.halted = true;
                    break Err(Stop::Halt);
                }
                Ok(StepDone::Shutdown) => break Err(Stop::Shutdown),
                Err(Stop::Io(req)) => break Err(Stop::Io(req)),
                Err(Stop::Exception { vector, error_code }) => {
                    // Packages the exception through the IDT.
                    let r = cpu.deliver(&mut self.bus, vector, error_code, false);
                    match r {
                        Ok(()) => continue,
                        Err(Stop::Shutdown) => break Err(Stop::Shutdown),
                        Err(_) => break Err(Stop::Shutdown),
                    }
                }
                Err(Stop::Halt) => break Err(Stop::Halt),
                Err(Stop::Shutdown) => break Err(Stop::Shutdown),
                Err(Stop::Budget) => break Ok(None),
            }
        };
        // Apply any IPI triggered by an APIC MMIO access during the run.
        let ipi = cpu.last_ipi.take();
        drop(cpu);
        if let Some(ipi) = ipi {
            self.deliver_ipi(ipi);
        }
        match result {
            Ok(None) => Ok(None),
            Ok(Some(ex)) => Ok(Some(ex)),
            Err(Stop::Halt) => {
                self.halted = true;
                drop(self.cpu.lock().unwrap_or_else(|e| e.into_inner()));
                Ok(Some(Exit::Yield))
            }
            Err(Stop::Shutdown) => Ok(Some(Exit::Shutdown)),
            Err(Stop::Io(req)) => {
                match req {
                    IoReq::PioIn { port, size } => {
                        let n = size.min(self.exit_buf.len());
                        self.exit_buf[..n].fill(0);
                        self.exit_info = Some((port as u64, n, false, 0));
                        self.pending_io = PendingIo::None;
                        Ok(Some(Exit::Io(IoAccess::PioIn {
                            port,
                            data: &mut self.exit_buf[..n],
                        })))
                    }
                    IoReq::PioOut { port, value, size } => {
                        let n = size.min(self.exit_buf.len());
                        let bytes = value.to_le_bytes();
                        self.exit_buf[..n].copy_from_slice(&bytes[..n]);
                        self.exit_info = Some((port as u64, n, true, 1));
                        self.pending_io = PendingIo::PioOut { port, size };
                        Ok(Some(Exit::Io(IoAccess::PioOut {
                            port,
                            data: &self.exit_buf[..n],
                        })))
                    }
                    IoReq::MmioRead { addr, size } => {
                        let n = size.min(self.exit_buf.len());
                        self.exit_buf[..n].fill(0);
                        self.exit_info = Some((addr, n, false, 2));
                        self.pending_io = PendingIo::None;
                        Ok(Some(Exit::Io(IoAccess::MmioRead {
                            addr,
                            data: &mut self.exit_buf[..n],
                        })))
                    }
                    IoReq::MmioWrite { addr, value, size } => {
                        let n = size.min(self.exit_buf.len());
                        let bytes = value.to_le_bytes();
                        self.exit_buf[..n].copy_from_slice(&bytes[..n]);
                        self.exit_info = Some((addr, n, true, 3));
                        self.pending_io = PendingIo::MmioWrite { addr, size };
                        Ok(Some(Exit::Io(IoAccess::MmioWrite {
                            addr,
                            data: &self.exit_buf[..n],
                        })))
                    }
                }
            }
            Err(_) => Ok(Some(Exit::Yield)),
        }
    }
}

impl TcgX86Vcpu {
    fn commit_serviced(&mut self) {
        if let Some((addr, size, write, kind)) = self.exit_info.take() {
            let mut val = 0u64;
            for (i, &b) in self.exit_buf.iter().take(size).enumerate() {
                val |= (b as u64) << (8 * i);
            }
            self.pending_io = match kind {
                0 => PendingIo::PioIn { port: addr as u16, size, value: val },
                2 => PendingIo::MmioRead { addr, size, value: val },
                1 => {
                    let _ = write;
                    PendingIo::PioOut { port: addr as u16, size }
                }
                3 => PendingIo::MmioWrite { addr, size },
                _ => PendingIo::None,
            };
        }
    }
}

// Add a helper for X86Cpu to consume Bus::req (used above).
impl X86Cpu {
    pub fn bus_req_take(&mut self) {}
}

impl VcpuState for TcgX86Vcpu {
    fn as_x86(&mut self) -> Option<&mut dyn X86VcpuState> {
        Some(self)
    }
}

impl X86VcpuState for TcgX86Vcpu {
    fn get_regs(&mut self) -> Result<Regs, HvError> {
        Ok(self.cpu.lock().unwrap_or_else(|e| e.into_inner()).get_regs())
    }
    fn set_regs(&mut self, r: &Regs) -> Result<(), HvError> {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).set_regs(r);
        Ok(())
    }
    fn get_sregs(&mut self) -> Result<Sregs, HvError> {
        Ok(self.cpu.lock().unwrap_or_else(|e| e.into_inner()).get_sregs())
    }
    fn set_sregs(&mut self, s: &Sregs) -> Result<(), HvError> {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).set_sregs(s);
        Ok(())
    }
    fn get_fpu(&mut self) -> Result<Fpu, HvError> {
        Ok(self.cpu.lock().unwrap_or_else(|e| e.into_inner()).fpu)
    }
    fn set_fpu(&mut self, f: &Fpu) -> Result<(), HvError> {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).fpu = *f;
        Ok(())
    }
    fn get_lapic(&mut self) -> Result<LapicState, HvError> {
        let g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.get_lapic())
    }
    fn set_lapic(&mut self, l: &LapicState) -> Result<(), HvError> {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).set_lapic(l, now_ns());
        Ok(())
    }
    fn get_msrs(&mut self, msrs: &mut Msrs) -> Result<usize, HvError> {
        let g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.get_msrs_into(msrs, now_ns()))
    }
    fn set_msrs(&mut self, msrs: &Msrs) -> Result<(), HvError> {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).set_msrs_from(msrs, now_ns());
        Ok(())
    }
    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        let g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.fpu.xmm.iter().flatten().copied().collect())
    }
    fn set_xsave(&mut self, _xsave: &[u8]) -> Result<(), HvError> {
        Ok(())
    }
    fn get_xcr0(&mut self) -> Result<u64, HvError> {
        Ok(self.cpu.lock().unwrap_or_else(|e| e.into_inner()).xcr0)
    }
    fn set_xcr0(&mut self, value: u64) -> Result<(), HvError> {
        // XCR0 may only enable x87 + SSE (bits 0..1): AVX is not advertised (leaf 1 ECX[28]=0 and
        // leaf 0xD/2 reports a YMM component that cannot be enabled), so clamp to 0x3.
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).xcr0 = value & 0x3;
        Ok(())
    }
    fn get_mp_state(&mut self) -> Result<u32, HvError> {
        let g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.mp_state)
    }
    fn set_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        let mut g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        g.mp_state = state;
        g.halted = state == crate::hv::MP_STATE_HALTED;
        Ok(())
    }
    fn set_cpuid(&mut self, entries: &[CpuidEntry]) -> Result<(), HvError> {
        // The shared CPU model builder (cpumodel.rs) emits qemu Skylake's XCR0=7 layout
        // (x87|SSE|AVX, 0x340 bytes) for the KVM backends. The TCG interpreter does not model
        // AVX/YMM (leaf 1 ECX[28]=0, XCR0 clamped to 0x3), so the kernel's enabled xstate set is
        // x87+SSE = 0x240 bytes while EBX advertises 0x340 -> "XSAVE consistency problem:
        // size 576 != kernel_size 832" -> XSAVE disabled -> legacy 0x240 memset into the 0xf80
        // task_struct -> adjacent task->stack corruption (kthread NULL deref). Rewrite leaf 0xD
        // to the self-consistent x87|SSE-only layout the interpreter actually supports.
        let mut v = entries.to_vec();
        // Leaf 0x15 (TSC/core-crystal ratio) makes Linux compute
        //   lapic_timer_period = crystal_khz * 1000 / HZ  (arch/x86/kernel/tsc.c)
        // for the LAPIC timer. The TCG LAPIC bus runs at 1 GHz, not at the crystal frequency
        // (crystal_khz = tsc_khz * eax / ebx = 2000 * 1/2000 = 1 MHz => lapic_timer_period=1000,
        // timers armed with 0xfa/16 at a claimed 1 MHz bus). Observed symptom: LVT_TIMER=0x200ec
        // periodic vec 0xec with init_count=0xfa and div=16 => one interrupt every ~4 us of
        // boot-clock time (~6 interpreter instructions), so the guest starved at constant IRQ
        // delivery and froze right after "VFS: Finished mounting rootfs". Drop leaves 0x15/0x16
        // for the TCG backend so Linux calibrates the LAPIC timer itself (as with QEMU no-TSC-leaf
        // hosts); the TSC frequency still comes from CPUID 0x40000010.
        v.retain(|e| e.function != 0x15 && e.function != 0x16);
        if v.iter().any(|e| e.function == 0xd) {
            v.retain(|e| e.function != 0xd);
            let mut mk = |sub: u32, eax: u32, ebx: u32, ecx: u32, edx: u32| {
                let mut e = CpuidEntry::default();
                e.function = 0xd;
                e.index = sub;
                e.flags = 1;
                e.eax = eax;
                e.ebx = ebx;
                e.ecx = ecx;
                e.edx = edx;
                e
            };
            // 0xD/0: XCR0 supported = x87|SSE (0x3); max size = size with XCR0=3 = 0x240.
            // 0xD/1: XSAVEOPT(0)|XSAVEC(1)|XGETBV1(2) available; EBX = size for XCR0=3.
            // 0xD/2: no YMM component (EAX=0, EBX=0): AVX is not advertised.
            v.push(mk(0, 0x3, 0x240, 0x240, 0));
            v.push(mk(1, 0x7, 0x240, 0, 0));
            v.push(mk(2, 0, 0, 0, 0));
            v.push(mk(3, 0, 0, 0, 0));
            v.sort_by_key(|e| (e.function, e.index));
        }
        self.cpuid_table = v.clone();
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).cpuid = v.clone();
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
            eprintln!("[x86-tcg] set_cpuid id={} entries={}", self.id, v.len());
        }
        if self.id == 0 {
            *self.shared.cpuid.lock().unwrap_or_else(|e| e.into_inner()) = v;
        }
        Ok(())
    }
    fn get_tsc_khz(&mut self) -> Result<u32, HvError> {
        Ok(self.shared.tsc_khz)
    }
    fn set_tsc_khz(&mut self, khz: u32) -> Result<(), HvError> {
        if khz > 0 {
            self.cpu.lock().unwrap_or_else(|e| e.into_inner()).tsc_khz = khz;
        }
        Ok(())
    }
    fn reset_debug_regs(&mut self) -> Result<(), HvError> {
        Ok(())
    }
    fn reset_vcpu_events(&mut self) -> Result<(), HvError> {
        let mut g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        g.pending_intr = None;
        g.nmi_pending = false;
        Ok(())
    }
}

impl Vcpu for TcgX86Vcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        self.commit_serviced();
        match self.run_step()? {
            Some(ex) => Ok(ex),
            None => Ok(Exit::Yield),
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        self.commit_serviced();
        match self.run_step()? {
            Some(ex) => Ok(OwnedExit::from_exit(&ex)),
            None => Ok(OwnedExit::Yield),
        }
    }

    fn commit_read(&mut self, data: &[u8]) {
        let n = data.len().min(self.exit_buf.len());
        self.exit_buf[..n].copy_from_slice(&data[..n]);
        self.commit_serviced();
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        let g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        Some(VcpuDebug {
            rip: g.rip,
            rsp: g.regs[crate::arch::x86_64::tcg::cpu::RSP],
            cr3: g.cr3,
            rflags: g.rflags,
            cr2: g.cr2,
        })
    }

    fn inject_interrupt(&mut self, vector: u8) {
        self.cpu.lock().unwrap_or_else(|e| e.into_inner()).pending_intr = Some(vector);
    }

    fn reset_to_vector(&mut self) -> Result<(), HvError> {
        let mut g = self.cpu.lock().unwrap_or_else(|e| e.into_inner());
        g.rip = 0xfff0;
        g.cs.base = 0xffff_0000;
        g.cs.attr = 0x9b;
        g.cs_sel = 0xf000;
        g.cr0 = 0x6000_0010;
        g.efer = 0;
        g.rflags = 2;
        Ok(())
    }

    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
        // The interpreter is not blocked in a kernel ioctl, so a host kick needs no signal: the
        // run loop checks pending state on every slice. Install a no-op kick callback so the
        // generic loop does not SIGUSR1 this thread.
        let _ = ctl.kick_cb.set(Arc::new(|| {}));
    }
}
