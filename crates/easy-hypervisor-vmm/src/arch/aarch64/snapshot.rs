//! AArch64 vCPU snapshot state: general registers (`ArmRegs`: x0..x30, SP_EL0/EL1, PC, PSTATE)
//! plus an opaque list of system-register values. Serialized in the same per-vCPU slot the x86
//! snapshot uses; the 64-bit fields are little-endian on the wire.

use crate::arch::arm_types::ArmRegs;
use crate::hv::{self, VcpuState};
use crate::snapshot::SnapshotError;

/// One AArch64 vCPU's snapshot state.
#[derive(Default)]
pub(crate) struct VcpuStateSnap {
    pub(crate) regs: ArmRegs,
    /// (KVM_REG_ARM64_SYSREG id, value) pairs captured with `get_one_reg`.
    pub(crate) sysregs: Vec<(u64, u64)>,
}

/// Architected system registers captured in an AArch64 snapshot (EL1 state the kernel expects
/// to survive a restore): SCTLR_EL1, TTBR0/1_EL1, TCR_EL1, MAIR_EL1, VBAR_EL1, SP_EL0/1,
/// ELR_EL1, SPSR_EL1, TPIDR_EL0/1, CNTKCTL_EL1. Encoded as KVM_REG_ARM64_SYSREG ids.
const SNAP_SYSREGS: &[(u64, u64, u64, u64, u64)] = &[
    (3, 0, 1, 0, 0), // SCTLR_EL1
    (3, 0, 2, 0, 0), // TTBR0_EL1
    (3, 0, 2, 0, 1), // TTBR1_EL1
    (3, 0, 2, 0, 2), // TCR_EL1
    (3, 0, 10, 2, 0), // MAIR_EL1
    (3, 0, 12, 0, 0), // VBAR_EL1
    (3, 3, 13, 0, 1), // TPIDR_EL0
    (3, 3, 13, 0, 2), // TPIDR_EL1
    (3, 0, 14, 1, 0), // CNTKCTL_EL1
    (3, 0, 4, 2, 0), // SP_EL0 (informational)
    (3, 0, 4, 2, 1), // SP_EL1
];

fn sysreg_id_enc(t: (u64, u64, u64, u64, u64)) -> u64 {
    crate::arch::arm_types::KVM_REG_ARM64
        | (3u64 << 52)
        | (0x0013_0000u64)
        | (t.0 << 14)
        | (t.1 << 11)
        | (t.2 << 7)
        | (t.3 << 3)
        | t.4
}

impl VcpuStateSnap {
    pub(crate) fn capture(v: &mut dyn VcpuState) -> Result<Self, SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        let regs = v.get_arm_regs().map_err(berr)?;
        let mut sysregs = Vec::new();
        for &t in SNAP_SYSREGS {
            let id = sysreg_id_enc(t);
            if let Ok(val) = v.get_one_reg(id) {
                sysregs.push((id, val));
            }
        }
        Ok(VcpuStateSnap { regs, sysregs })
    }

    pub(crate) fn apply(&self, v: &mut dyn VcpuState) -> Result<(), SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        v.set_arm_regs(&self.regs).map_err(berr)?;
        for &(id, val) in &self.sysregs {
            if let Err(e) = v.set_one_reg(id, val) {
                tracing::debug!(id = format!("{id:#x}"), err = %e, "snapshot: sysreg restore failed");
            }
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut impl std::io::Write) -> Result<(), SnapshotError> {
        let mut wr = |b: &[u8]| w.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()));
        for x in &self.regs.x {
            wr(&x.to_le_bytes())?;
        }
        wr(&self.regs.sp_el0.to_le_bytes())?;
        wr(&self.regs.sp_el1.to_le_bytes())?;
        wr(&self.regs.pc.to_le_bytes())?;
        wr(&self.regs.pstate.to_le_bytes())?;
        wr(&(self.sysregs.len() as u32).to_le_bytes())?;
        for (id, val) in &self.sysregs {
            wr(&id.to_le_bytes())?;
            wr(&val.to_le_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn read(f: &mut impl std::io::Read) -> Result<Self, SnapshotError> {
        fn rd64(f: &mut impl std::io::Read) -> Result<u64, SnapshotError> {
            let mut b = [0u8; 8];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Ok(u64::from_le_bytes(b))
        }
        let mut regs = ArmRegs::default();
        for i in 0..31 {
            regs.x[i] = rd64(f)?;
        }
        regs.sp_el0 = rd64(f)?;
        regs.sp_el1 = rd64(f)?;
        regs.pc = rd64(f)?;
        regs.pstate = rd64(f)?;
        let mut n = [0u8; 4];
        f.read_exact(&mut n).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let count = u32::from_le_bytes(n) as usize;
        if count > 4096 {
            return Err(SnapshotError::Format("unreasonable sysreg count".into()));
        }
        let mut sysregs = Vec::with_capacity(count);
        for _ in 0..count {
            let id = rd64(f)?;
            let val = rd64(f)?;
            sysregs.push((id, val));
        }
        Ok(VcpuStateSnap { regs, sysregs })
    }
}
