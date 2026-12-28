//! AArch64 software CPU emulator (TCG) — the `hv` backend used when no hardware hypervisor is
//! available (e.g. x86_64 hosts, CI runners without `/dev/kvm`) or when `hypervisor = "tcg"` is
//! configured explicitly.
//!
//! The A64 interpreter core (`cpu`, `mmu`, `fp`, `neon`, `simd`, `crypto`, `softfloat`) and the
//! GICv2 / PSCI / bus models are vendored from the MIT-licensed `ruvm` project (see
//! `THIRD_PARTY_LICENSES.md`). `machine` implements the `hv` seam (`TcgAarch64` / `TcgVm` /
//! `TcgVcpu`) and bridges every MMIO access into the shared `Devices` model (virtio-mmio, PL011).
#![allow(dead_code, unreachable_pub)]

pub mod bus;
pub mod cpu;
mod gic;
mod machine;
#[cfg(unix)]
pub mod jit;
#[cfg(all(target_arch = "aarch64", unix))]
pub mod jit_arm64;
#[cfg(unix)]
pub mod trans;
pub mod psci;
pub mod softfloat;

pub use cpu::Aarch64;
pub use machine::{TcgAarch64, TcgVm, TcgVcpu};

/// Maximum vCPUs the TCG board supports (GICv2 model limit).
pub const MAX_CPUS: usize = 8;

/// Why the CPU stopped executing (PSCI SYSTEM_OFF/RESET, an unimplemented instruction, ...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The guest powered off / halted with this exit code.
    Halt(i32),
    /// The guest asked for a reset.
    Reset,
    /// The guest executed something the interpreter does not implement.
    Fatal(String),
}

/// Interface every emulated CPU implements.
pub trait Cpu: std::any::Any {
    fn as_any(&mut self) -> &mut dyn std::any::Any;
    fn name(&self) -> &'static str;
    fn pc(&self) -> u64;
    fn set_pc(&mut self, pc: u64);
    /// Execute exactly one instruction.
    fn step(&mut self, bus: &mut bus::Bus) -> Result<(), Stop>;
    /// Human-readable register dump.
    fn dump(&self) -> String;
    /// When an idle (WFI) CPU would wake up by itself: its next timer deadline (board time).
    fn wake_deadline(&self, _bus: &bus::Bus) -> u64 {
        u64::MAX
    }
    /// Execute up to `n` instructions, advancing the board clock one tick per instruction.
    fn run(&mut self, bus: &mut bus::Bus, n: u64) -> (u64, Option<Stop>) {
        for k in 0..n {
            bus.clint.mtime += 1;
            if let Err(s) = self.step(bus) {
                return (k + 1, Some(s));
            }
            if let Some(code) = bus.halt {
                return (k + 1, Some(Stop::Halt(code)));
            }
        }
        (n, None)
    }
}

/// Sign-extend the low `bits` bits of `v` to 64 bits.
#[inline]
pub fn sext(v: u64, bits: u32) -> u64 {
    let s = 64 - bits;
    (((v << s) as i64) >> s) as u64
}
