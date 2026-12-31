//! Decoding of a `SYS_VM_ENTER` result (seL4 vmenter ABI).

use crate::vmcs;

/// Exit information decoded from the 25 MRs a `SYS_VM_ENTER` returns.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VmExitInfo {
    pub rip: u64,
    pub reason: u64,
    pub qual: u64,
    pub instruction_len: u64,
    pub fault_gpa: u64,
    pub rflags: u64,
    pub int_state: u64,
    pub cr3: u64,
    /// Guest GPRs in seL4 `VCPUContext` order: RAX, RBX, RCX, RDX, RSI, RDI,
    /// RBP, R8..R15.
    pub gprs: [u64; 15],
    /// True when VM entry failed (`VMFAIL` marker / reason == u64::MAX).
    pub vmfail: bool,
}

/// Intel VM-exit basic reason codes (SDM 25.2).
pub mod reason {
    pub const EXCEPTION_OR_NMI: u64 = 0;
    pub const EXTERNAL_INT: u64 = 1;
    pub const CPUID: u64 = 10;
    pub const HLT: u64 = 12;
    pub const IO: u64 = 30;
    pub const RDMSR: u64 = 31;
    pub const WRMSR: u64 = 32;
    pub const EPT_VIOLATION: u64 = 48;
    pub const VMENTRY_FAIL: u64 = 0xFFFF;
}

/// Decode the 25 MRs (MR0..MR3 from registers, MR4..MR24 from the IPC buffer)
/// returned by `SYS_VM_ENTER`.
pub fn decode_vm_exit(mr: &[u64; 25]) -> VmExitInfo {
    let raw_reason = mr[3];
    let vmfail = raw_reason == u64::MAX;
    let mut gprs = [0u64; 15];
    gprs.copy_from_slice(&mr[10..25]);
    VmExitInfo {
        rip: mr[0],
        reason: if vmfail { reason::VMENTRY_FAIL } else { raw_reason & 0xffff },
        qual: mr[4],
        instruction_len: mr[5],
        fault_gpa: mr[6],
        rflags: mr[7],
        int_state: mr[8],
        cr3: mr[9],
        gprs,
        vmfail,
    }
}

/// Exit qualification helpers (Intel SDM 27.2.1 for I/O, 28.2.1 for EPT).
pub fn io_port(qual: u64) -> u16 { ((qual >> 16) & 0xffff) as u16 }
pub fn io_size(qual: u64) -> u8 { ((qual & 0x7) + 1) as u8 }
pub fn io_is_in(qual: u64) -> bool { qual & 1 != 0 }

/// EPT violation qualification: bit0 read, bit1 write, bit2 execute.
pub fn ept_is_read(qual: u64) -> bool { qual & 1 != 0 }
pub fn ept_is_write(qual: u64) -> bool { qual & 2 != 0 }
pub fn ept_is_exec(qual: u64) -> bool { qual & 4 != 0 }

/// `VCPU_ReadVMCS` for the exit fields of an exit info.
pub fn exit_field(info: &VmExitInfo, which: u64) -> u64 {
    match which {
        0 => info.rip,
        1 => info.reason,
        2 => info.qual,
        3 => info.instruction_len,
        4 => info.fault_gpa,
        n if (5..20).contains(&n) => info.gprs[(n - 5) as usize],
        _ => 0,
    }
}

/// The VMCS field read for an exit-info slot (`OP_VCPU_EXITINFO`).
pub fn exit_vmcs_field(which: u64) -> u32 {
    match which {
        0 => vmcs::GUEST_RIP,
        1 => vmcs::EXIT_REASON,
        2 => vmcs::EXIT_QUALIFICATION,
        3 => vmcs::DATA_EXIT_INSTRUCTION_LEN,
        4 => vmcs::DATA_GUEST_PHYSICAL_ADDRESS,
        _ => vmcs::GUEST_RIP,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hlt() {
        let mut mr = [0u64; 25];
        mr[0] = 0x1000;
        mr[3] = reason::HLT;
        mr[4] = 0x1122;
        mr[10] = 0xaa;
        mr[24] = 0xbb;
        let e = decode_vm_exit(&mr);
        assert!(!e.vmfail);
        assert_eq!(e.reason, reason::HLT);
        assert_eq!(e.rip, 0x1000);
        assert_eq!(e.qual, 0x1122);
        assert_eq!(e.gprs[0], 0xaa);
        assert_eq!(e.gprs[14], 0xbb);
        assert_eq!(exit_field(&e, 5), 0xaa);
    }

    #[test]
    fn decode_vmfail() {
        let mut mr = [0u64; 25];
        mr[3] = u64::MAX;
        mr[4] = u64::MAX;
        let e = decode_vm_exit(&mr);
        assert!(e.vmfail);
        assert_eq!(e.reason, reason::VMENTRY_FAIL);
    }

    #[test]
    fn io_qual_helpers() {
        let qual = (0x3f8u64 << 16) | 1;
        assert_eq!(io_port(qual), 0x3f8);
        assert_eq!(io_size(qual), 2);
        assert!(io_is_in(qual));
    }
}
