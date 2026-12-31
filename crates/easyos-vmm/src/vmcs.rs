//! Intel VMCS field encodings used by the easyos VMM (seL4 x86_64 VCPU ABI).
//!
//! These are the raw VMCS encodings accepted by `VCPU_WriteVMCS` /
//! `VCPU_ReadVMCS` (the kernel's whitelist is the seL4 `decodeWriteVMCS`
//! switch in `src/arch/x86/object/vcpu.c`).

// Guest-state fields.
pub const GUEST_ES_SELECTOR: u32 = 0x0800;
pub const GUEST_CS_SELECTOR: u32 = 0x0802;
pub const GUEST_SS_SELECTOR: u32 = 0x0804;
pub const GUEST_DS_SELECTOR: u32 = 0x0806;
pub const GUEST_FS_SELECTOR: u32 = 0x0808;
pub const GUEST_GS_SELECTOR: u32 = 0x080a;
pub const GUEST_LDTR_SELECTOR: u32 = 0x080c;
pub const GUEST_TR_SELECTOR: u32 = 0x080e;
pub const GUEST_ES_LIMIT: u32 = 0x4800;
pub const GUEST_CS_LIMIT: u32 = 0x4802;
pub const GUEST_SS_LIMIT: u32 = 0x4804;
pub const GUEST_DS_LIMIT: u32 = 0x4806;
pub const GUEST_FS_LIMIT: u32 = 0x4808;
pub const GUEST_GS_LIMIT: u32 = 0x480a;
pub const GUEST_LDTR_LIMIT: u32 = 0x480c;
pub const GUEST_TR_LIMIT: u32 = 0x480e;
pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
pub const GUEST_ES_ACCESS_RIGHTS: u32 = 0x4814;
pub const GUEST_CS_ACCESS_RIGHTS: u32 = 0x4816;
pub const GUEST_SS_ACCESS_RIGHTS: u32 = 0x4818;
pub const GUEST_DS_ACCESS_RIGHTS: u32 = 0x481a;
pub const GUEST_FS_ACCESS_RIGHTS: u32 = 0x481c;
pub const GUEST_GS_ACCESS_RIGHTS: u32 = 0x481e;
pub const GUEST_LDTR_ACCESS_RIGHTS: u32 = 0x4820;
pub const GUEST_TR_ACCESS_RIGHTS: u32 = 0x4822;
pub const GUEST_INTERRUPTIBILITY: u32 = 0x4824;
pub const GUEST_ACTIVITY: u32 = 0x4826;
pub const GUEST_SMBASE: u32 = 0x4828;
pub const GUEST_SYSENTER_CS: u32 = 0x482a;
pub const GUEST_VMCS_LINK_POINTER: u32 = 0x2800;
pub const GUEST_DEBUGCTL: u32 = 0x2802;
pub const GUEST_PAT: u32 = 0x2804;
pub const GUEST_EFER: u32 = 0x2806;
pub const GUEST_CR0: u32 = 0x6800;
pub const GUEST_CR3: u32 = 0x6802;
pub const GUEST_CR4: u32 = 0x6804;
pub const GUEST_ES_BASE: u32 = 0x6806;
pub const GUEST_CS_BASE: u32 = 0x6808;
pub const GUEST_SS_BASE: u32 = 0x680a;
pub const GUEST_DS_BASE: u32 = 0x680c;
pub const GUEST_FS_BASE: u32 = 0x680e;
pub const GUEST_GS_BASE: u32 = 0x6810;
pub const GUEST_TR_BASE: u32 = 0x6814;
pub const GUEST_GDTR_BASE: u32 = 0x6816;
pub const GUEST_IDTR_BASE: u32 = 0x6818;
pub const GUEST_DR7: u32 = 0x681a;
pub const GUEST_RSP: u32 = 0x681c;
pub const GUEST_RIP: u32 = 0x681e;
pub const GUEST_RFLAGS: u32 = 0x6820;
pub const GUEST_PENDING_DEBUG: u32 = 0x6822;
pub const GUEST_SYSENTER_ESP: u32 = 0x6824;
pub const GUEST_SYSENTER_EIP: u32 = 0x6826;
pub const GUEST_VPID: u32 = 0x0000;

// Control fields.
pub const CTL_PIN: u32 = 0x4000;
pub const CTL_PRIMARY: u32 = 0x4002;
pub const CTL_EXCEPTION_BITMAP: u32 = 0x4004;
pub const CTL_EXIT: u32 = 0x400c;
pub const CTL_ENTRY: u32 = 0x4012;
pub const CTL_ENTRY_INT_INFO: u32 = 0x4016;
pub const CTL_SECONDARY: u32 = 0x401e;
pub const CTL_EPT_PTR: u32 = 0x201a;
pub const CTL_CR0_MASK: u32 = 0x6000;
pub const CTL_CR0_READ_SHADOW: u32 = 0x6004;

// VM-exit info fields.
pub const EXIT_REASON: u32 = 0x4402;
pub const EXIT_QUALIFICATION: u32 = 0x6400;
pub const EXIT_INTERRUPT_INFO: u32 = 0x4404;
pub const DATA_INSTRUCTION_ERROR: u32 = 0x4400;
pub const DATA_EXIT_INSTRUCTION_LEN: u32 = 0x440c;
pub const DATA_GUEST_PHYSICAL_ADDRESS: u32 = 0x2400;

// Primary controls bits.
pub const PRIMARY_HLT_EXITING: u64 = 1 << 7;
pub const PRIMARY_ACTIVATE_SECONDARY: u64 = 1 << 31;
// Secondary controls bits.
pub const SECONDARY_ENABLE_EPT: u64 = 1 << 1;
pub const SECONDARY_UNRESTRICTED_GUEST: u64 = 1 << 7;
pub const SECONDARY_ENABLE_VPID: u64 = 1 << 5;
// Entry controls bits.
pub const ENTRY_IA32E_MODE_GUEST: u64 = 1 << 9;

/// 64-bit flat code segment access rights: G=1, L=1, D=0, P=1, DPL0, S=1, type=0xB.
pub const AR_CODE64: u64 = 0xA09B;
/// 64-bit flat data/stack segment access rights: G=1, D/B=1, P=1, DPL0, S=1, type=0x3.
pub const AR_DATA64: u64 = 0xC093;
/// 32-bit busy TSS access rights (seL4 VMMs set TR selector 0x18, limit 0x67, AR 0x8B).
pub const AR_TSS_BUSY: u64 = 0x8B;
/// LDTR unusable: P=0, S=1, type=0x2, DPL0.
pub const AR_LDTR_UNUSABLE: u64 = 0x0001_0002;
/// DR7 fixed bit 10 = 1.
pub const DR7_RESET: u64 = 0x400;
/// Default IA32_PAT (WB for the standard memory types).
pub const PAT_DEFAULT: u64 = 0x0007_0406_0007_0406;
