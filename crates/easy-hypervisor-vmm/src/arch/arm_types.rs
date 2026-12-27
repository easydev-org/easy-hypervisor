//! AArch64 architectural guest state (backend-neutral POD types).
//!
//! AArch64 has no `kvm_regs`/`kvm_sregs` pair: every register is addressed by a 64-bit
//! `KVM_REG_ARM64` id and read/written through `KVM_GET_ONE_REG`/`KVM_SET_ONE_REG`. These types are
//! the neutral shape the boot code and snapshot layer work against; the KVM backend converts to and
//! from the `KVM_REG_ARM_CORE` block and the `KVM_REG_ARM64_SYSREG` ids.
//!
//! Layout of the core register block (see `arch/arm64/include/uapi/asm/kvm.h`):
//!   * `KVM_REG_ARM_CORE` is an array of 32-bit slots:
//!       0..31   x0..x30 (each 64-bit, two slots) — `KVM_REG_ARM_CORE_REG(regs.regs[i])`
//!       32      sp_el0, 33 sp_el1, 34 elr_el1, 35 spsr[0] (spsr_el1), 36 spsr[1] (spsr_abt),
//!       37 spsr[2] (spsr_und), 38 spsr[3] (spsr_irq), 39 spsr[4] (spsr_fiq), 40 fp_regs ...
//!   * `pc` is `KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE | (32 * 2 + ...)` — the kernel
//!     places it at offset `offsetof(kvm_regs, regs.pc)` = 32 * 8 (see `KVM_CORE_REG_PC` below).
//!
//! Only the fields the boot/snapshot path needs are modelled; everything else round-trips through the
//! opaque `sysregs` list (id, value) so a snapshot restores unknown system registers too.

/// General-purpose registers x0..x30, SP, PC and PSTATE (AArch64 `kvm_regs` equivalent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArmRegs {
    /// x0..x30 (index 0..=30).
    pub x: [u64; 31],
    /// SP_EL0 (the EL0 stack pointer; SP_EL1 is banked and lives in `sp_el1`).
    pub sp_el0: u64,
    /// SP_EL1 (kernel stack pointer when running at EL1h).
    pub sp_el1: u64,
    /// Program counter (ELR_EL1 when the vCPU is parked in the host).
    pub pc: u64,
    /// PSTATE (SPSR_EL1) — flags + DAIF + mode bits (e.g. `0x3c5` = EL1h with IRQ/FIQ masked).
    pub pstate: u64,
}

/// A single system-register value keyed by its `KVM_REG_ARM64_SYSREG` id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SysReg {
    pub id: u64,
    pub value: u64,
}

/// AArch64 vCPU state (the neutral `VcpuState` payload for this ISA).
#[derive(Clone, Debug, Default)]
pub struct ArmVcpuState {
    pub regs: ArmRegs,
    /// System registers captured in snapshot order (opaque id/value pairs).
    pub sysregs: Vec<SysReg>,
}

/// Core-register offsets inside the `KVM_REG_ARM_CORE` index space (32-bit slot units), matching
/// `arch/arm64/include/uapi/asm/kvm.h`:
///   `KVM_REG_ARM_CORE_REG(name) = (offsetof(struct kvm_regs, name) / sizeof(__u32))`
pub const CORE_REG_OFFSET: u64 = 0;
/// `offsetof(struct kvm_regs, regs[0]) / 4` = 0; each x register is 2 slots (64-bit).
pub const CORE_REG_X: u64 = 0;
/// `offsetof(struct kvm_regs, sp_el0) / 4` = 32 * 2 = 64.
pub const CORE_REG_SP_EL0: u64 = 64;
/// `offsetof(struct kvm_regs, sp_el1) / 4` = 65.
pub const CORE_REG_SP_EL1: u64 = 65;
/// `offsetof(struct kvm_regs, elr_el1) / 4` = 66.
pub const CORE_REG_ELR_EL1: u64 = 66;
/// `offsetof(struct kvm_regs, spsr[0]) / 4` = 67 (SPSR_EL1).
pub const CORE_REG_SPSR_EL1: u64 = 67;
/// `offsetof(struct kvm_regs, fp_regs) / 4` = 72 (FP/SIMD block starts here).
pub const CORE_REG_FP: u64 = 72;

/// Build the `KVM_REG_ARM_CORE` one-reg id for a 32-bit slot index.
/// `KVM_REG_ARM64 = 0x6000_0000_0000_0000`, `KVM_REG_ARM_CORE = 0x0010_0000`,
/// `KVM_REG_SIZE_U32 = 0x2 << 52`, `KVM_REG_SIZE_U64 = 0x3 << 52`.
pub const fn kvm_reg_arm_core_u32(slot: u64) -> u64 {
    KVM_REG_ARM64 | (0x2u64 << 52) | (0x0010_0000u64) | slot
}
/// Build the `KVM_REG_ARM_CORE` one-reg id for a 64-bit core register slot.
pub const fn kvm_reg_arm_core_u64(slot: u64) -> u64 {
    KVM_REG_ARM64 | (0x3u64 << 52) | (0x0010_0000u64) | slot
}

/// `KVM_REG_ARM64` (arch field, bits 56..63).
pub const KVM_REG_ARM64: u64 = 0x6000_0000_0000_0000;

impl ArmRegs {
    /// Reset state: everything zero, PC at `entry`, EL1h with DAIF masked.
    pub fn reset(entry: u64) -> Self {
        ArmRegs {
            pc: entry,
            pstate: 0x3c5,
            ..Default::default()
        }
    }

    /// x0..x30 as a slice.
    pub fn x(&self) -> &[u64; 31] {
        &self.x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_state_is_el1h_masked() {
        let r = ArmRegs::reset(0x4008_0000);
        assert_eq!(r.pc, 0x4008_0000);
        assert_eq!(r.pstate & 0xf, 0x5, "EL1h mode");
        assert_eq!(r.pstate & 0x3c0, 0x3c0, "DAIF masked");
        assert!(r.x.iter().all(|&v| v == 0));
    }

    #[test]
    fn core_reg_ids_encode_size_and_offset() {
        assert_eq!(kvm_reg_arm_core_u64(CORE_REG_X), 0x6030_0000_0010_0000);
        assert_eq!(kvm_reg_arm_core_u64(CORE_REG_X + 2), 0x6030_0000_0010_0002);
        assert_eq!(kvm_reg_arm_core_u32(CORE_REG_SPSR_EL1), 0x6020_0000_0010_0043);
        assert_eq!(kvm_reg_arm_core_u64(CORE_REG_ELR_EL1), 0x6030_0000_0010_0042);
    }
}
