//! x86_64 vCPU snapshot state: regs/sregs/fpu/lapic/xsave/xcr0/mp_state + MSR list, serialized in
//! the snapshot file next to the architecture-neutral sections. Extracted from `snapshot.rs` so an
//! AArch64 build stores `ArmRegs`/sysregs instead.

use crate::hv::{self, VcpuState};
use crate::snapshot::{read_struct, write_struct_bytes, SnapshotError};

/// x86_64 MSRs captured in a snapshot (guest architectural state only).
pub(crate) const SNAP_MSRS: &[u32] = &[
    0x0000_0010, // TSC
    0x0000_001b, // IA32_APIC_BASE
    0x0000_0174, // IA32_SYSENTER_CS
    0x0000_0175, // IA32_SYSENTER_ESP
    0x0000_0176, // IA32_SYSENTER_EIP
    0x0000_01a0, // IA32_MISC_ENABLE
    0x0000_0277, // IA32_PAT
    0xc000_0080, // IA32_EFER
    0xc000_0081, // IA32_STAR
    0xc000_0082, // IA32_LSTAR
    0xc000_0083, // IA32_CSTAR
    0xc000_0084, // IA32_SFMASK
    0xc000_0100, // FS_BASE
    0xc000_0101, // GS_BASE
    0xc000_0102, // KERNEL_GS_BASE
    0xc000_0103, // TSC_AUX
    0xc000_0088, // IA32_BIOS_SIGN_ID
    0x0000_048d, // IA32_SPEC_CTRL
    0x4b56_4d00, // MSR_KVM_WALL_CLOCK_NEW
    0x4b56_4d01, // MSR_KVM_SYSTEM_TIME_NEW (kvmclock)
    0x4b56_4d02, // MSR_KVM_ASYNC_PF_EN
    0x4b56_4d03, // MSR_KVM_STEAL_TIME
    0x4b56_4d04, // MSR_KVM_PV_EOI_EN
    0x0000_06e0, // IA32_TSC_DEADLINE (LAPIC timer in TSC-deadline mode)
];

/// One vCPU's full architectural state, as saved in the snapshot (backend-neutral types).
#[derive(Default)]
pub(crate) struct VcpuStateSnap {
    pub(crate) regs: crate::arch::x86_64::regs::Regs,
    pub(crate) sregs: crate::arch::x86_64::regs::Sregs,
    pub(crate) fpu: crate::arch::x86_64::regs::Fpu,
    pub(crate) lapic: crate::arch::x86_64::regs::LapicState,
    pub(crate) xsave: Option<Vec<u8>>,
    pub(crate) xcr0: Option<u64>,
    pub(crate) mp_state: Option<u32>,
    /// Model-specific registers that are NOT covered by regs/sregs and reset to 0 on a fresh vCPU:
    /// STAR/LSTAR/CSTAR/SFMASK/EFER, FS/GS/KERNEL_GS_BASE, TSC_AUX, PAT, SYSENTER_*, TSC, APIC_BASE,
    /// MISC_ENABLE, ... Restoring into a NEW vCPU without these left the kernel's syscall/interrupt
    /// entry points at 0 (MEASURED: cross-process restore double-faulted).
    pub(crate) msrs: Vec<(u32, u64)>,
}

pub(crate) fn capture_msrs(v: &mut dyn VcpuState) -> Vec<(u32, u64)> {
    let mut out = Vec::new();
    let Ok(x) = hv::x86_state(v) else { return out; };
    for &idx in SNAP_MSRS {
        let mut m = crate::arch::x86_64::regs::Msrs::new(1);
        m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data: 0 };
        if let Ok(n) = x.get_msrs(&mut m) {
            if n == 1 {
                out.push((idx, m.as_slice()[0].data));
            }
        }
    }
    out
}

pub(crate) fn restore_msrs(v: &mut dyn VcpuState, msrs: &[(u32, u64)]) {
    let Ok(x) = hv::x86_state(v) else { return; };
    for &(idx, val) in msrs {
        let mut m = crate::arch::x86_64::regs::Msrs::new(1);
        m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data: val };
        if let Err(e) = x.set_msrs(&m) {
            tracing::debug!(idx = format!("{idx:#x}"), err = %e, "snapshot: msr restore failed");
        }
    }
}

impl VcpuStateSnap {
    pub(crate) fn capture(v: &mut dyn VcpuState) -> Result<Self, SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        let msrs = capture_msrs(v);
        let x = hv::x86_state(v).map_err(berr)?;
        Ok(VcpuStateSnap {
            regs: x.get_regs().map_err(berr)?,
            sregs: x.get_sregs().map_err(berr)?,
            fpu: x.get_fpu().map_err(berr)?,
            lapic: x.get_lapic().map_err(berr)?,
            xsave: x.get_xsave().ok(),
            xcr0: x.get_xcr0().ok(),
            mp_state: x.get_mp_state().ok(),
            msrs,
        })
    }

    pub(crate) fn apply(&self, v: &mut dyn VcpuState) -> Result<(), SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        let x = hv::x86_state(v).map_err(berr)?;
        if let Some(mp) = self.mp_state {
            // Park the vCPU first: setting regs on a RUNNABLE vCPU can race, and an AP restored as
            // UNINITIALIZED/RUNNABLE needs the right MP state anyway.
            let _ = x.set_mp_state(mp);
        }
        x.set_sregs(&self.sregs).map_err(berr)?;
        x.set_regs(&self.regs).map_err(berr)?;
        x.set_fpu(&self.fpu).map_err(berr)?;
        x.set_lapic(&self.lapic).map_err(berr)?;
        if let Some(b) = &self.xsave {
            let _ = x.set_xsave(b);
        }
        if let Some(xc) = self.xcr0 {
            let _ = x.set_xcr0(xc);
        }
        restore_msrs(v, &self.msrs);
        // A guest halted in `hlt` is saved with MP_STATE=HALTED. Restoring HALTED into a fresh vCPU
        // leaves it parked with no pending interrupt (the LAPIC timer was not re-armed for the new
        // process), so the guest never resumes. Make it RUNNABLE so the backend re-enters the guest,
        // which re-evaluates pending IRQs / timer expiry. (APs keep their saved state.)
        if self.mp_state == Some(crate::hv::MP_STATE_HALTED) {
            if let Ok(x) = hv::x86_state(v) {
                let _ = x.set_mp_state(crate::hv::MP_STATE_RUNNABLE);
            }
            // Re-arm the LAPIC TSC-deadline timer on the now-runnable vCPU.
            restore_msrs(v, &self.msrs);
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut impl std::io::Write) -> Result<(), SnapshotError> {
        let mut wr = |b: &[u8]| w.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()));
        wr(&write_struct_bytes(&self.regs))?;
        wr(&write_struct_bytes(&self.sregs))?;
        wr(&write_struct_bytes(&self.fpu))?;
        wr(&write_struct_bytes(&self.lapic))?;
        match &self.xsave {
            Some(b) => {
                wr(&1u8.to_le_bytes())?;
                wr(&(b.len() as u32).to_le_bytes())?;
                wr(b)?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        match self.xcr0 {
            Some(x) => {
                wr(&1u8.to_le_bytes())?;
                wr(&x.to_le_bytes())?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        match self.mp_state {
            Some(m) => {
                wr(&1u8.to_le_bytes())?;
                wr(&m.to_le_bytes())?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        wr(&(self.msrs.len() as u32).to_le_bytes())?;
        for (idx, val) in &self.msrs {
            wr(&idx.to_le_bytes())?;
            wr(&val.to_le_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn read(f: &mut impl std::io::Read) -> Result<Self, SnapshotError> {
        let regs = read_struct(f)?;
        let sregs = read_struct(f)?;
        let fpu = read_struct(f)?;
        let lapic = read_struct(f)?;
        let mut has = [0u8; 1];
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let xsave = if has[0] != 0 {
            let mut lb = [0u8; 4];
            f.read_exact(&mut lb).map_err(|e| SnapshotError::Io(e.to_string()))?;
            let n = u32::from_le_bytes(lb) as usize;
            let mut b = vec![0u8; n];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(b)
        } else {
            None
        };
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let xcr0 = if has[0] != 0 {
            let mut b = [0u8; 8];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(u64::from_le_bytes(b))
        } else {
            None
        };
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let mp_state = if has[0] != 0 {
            let mut b = [0u8; 4];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(u32::from_le_bytes(b))
        } else {
            None
        };
        let mut msrs = Vec::new();
        let mut nbuf = [0u8; 4];
        if f.read_exact(&mut nbuf).is_ok() {
            let n = u32::from_le_bytes(nbuf) as usize;
            if n <= 4096 {
                for _ in 0..n {
                    let mut e = [0u8; 12];
                    if f.read_exact(&mut e).is_err() {
                        break;
                    }
                    let idx = u32::from_le_bytes(e[0..4].try_into().unwrap());
                    let val = u64::from_le_bytes(e[4..12].try_into().unwrap());
                    msrs.push((idx, val));
                }
            }
        }
        Ok(VcpuStateSnap { regs, sregs, fpu, lapic, xsave, xcr0, mp_state, msrs })
    }
}

