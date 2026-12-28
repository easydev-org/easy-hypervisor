//! x86_64 guest TCG: pure-software x86_64 CPU emulator (long mode, real/protected mode, paging,
//! exceptions, MSRs, CPUID, APIC MMIO) behind the `hv` trait seam.
//!
//! The interpreter (`cpu` + `exec`) executes instructions natively in Rust against guest RAM
//! shared zero-copy with the VMM's `GuestMemoryMmap`. Device I/O (PIO ports and MMIO regions) is
//! reported as `hv::Exit::Io` and serviced by the shared `Devices` model, exactly like the AArch64
//! TCG backend. The local APIC is the same userspace xAPIC model HVF uses (`platform::lapic`).
//!
//! Guest ISA is a config choice, not a host property: this module builds on every host.

pub mod cpu;
pub mod exec;
pub mod machine;

pub use cpu::X86Cpu;
pub use machine::{TcgX86, TcgX86Vcpu, TcgX86Vm};

#[cfg(test)]
mod tests {
    use super::cpu::*;
    use super::exec::{Exec, StepDone};
    use super::machine::TcgX86;
    use crate::arch::x86_64::boot::gdt_entry;
    use crate::arch::x86_64::regs::{Dtable, Regs, Segment, Sregs};
    use crate::hv::{Hypervisor, MemorySlot, Vm, X86VcpuState};

    /// A tiny flat guest-RAM buffer (identity-addressed) for interpreter tests.
    struct TestMem {
        buf: Vec<u8>,
    }

    impl TestMem {
        fn new(size: usize) -> Self {
            TestMem { buf: vec![0; size] }
        }
        fn write(&mut self, addr: u64, bytes: &[u8]) {
            let a = addr as usize;
            self.buf[a..a + bytes.len()].copy_from_slice(bytes);
        }
        fn read(&self, addr: u64, len: usize) -> &[u8] {
            let a = addr as usize;
            &self.buf[a..a + len]
        }
        fn bus(&mut self) -> Bus {
            Bus::new(self.buf.as_mut_ptr(), self.buf.len())
        }
    }

    /// Put the CPU in 64-bit long mode with flat segments and identity paging (via the same
    /// `setup_long_mode` boot helper the machine uses), at `rip`.
    fn enter_long_mode(cpu: &mut X86Cpu, mem: &mut TestMem, rip: u64) {
        let mut s = Sregs {
            cs: Segment { base: 0, limit: 0xffff_ffff, selector: 8, type_: 0xb, present: 1, db: 0, s: 1, l: 1, g: 1, ..Default::default() },
            ds: Segment { base: 0, limit: 0xffff_ffff, selector: 0x10, type_: 3, present: 1, db: 1, s: 1, g: 1, ..Default::default() },
            es: Segment { base: 0, limit: 0xffff_ffff, selector: 0x10, type_: 3, present: 1, db: 1, s: 1, g: 1, ..Default::default() },
            ss: Segment { base: 0, limit: 0xffff_ffff, selector: 0x10, type_: 3, present: 1, db: 1, s: 1, g: 1, ..Default::default() },
            fs: Segment { base: 0, limit: 0xffff_ffff, selector: 0x10, type_: 3, present: 1, db: 1, s: 1, g: 1, ..Default::default() },
            gs: Segment { base: 0, limit: 0xffff_ffff, selector: 0x10, type_: 3, present: 1, db: 1, s: 1, g: 1, ..Default::default() },
            tr: Segment { base: 0, limit: 0x67, selector: 0x18, type_: 0xb, present: 1, s: 1, ..Default::default() },
            ..Default::default()
        };
        let gdt: [u64; 4] = [
            gdt_entry(0, 0, 0),
            gdt_entry(0xa09b, 0, 0xfffff),
            gdt_entry(0xc093, 0, 0xfffff),
            gdt_entry(0x808b, 0, 0xfffff),
        ];
        for (i, e) in gdt.iter().enumerate() {
            mem.write(0x500 + i as u64 * 8, &e.to_le_bytes());
        }
        s.gdt = Dtable { base: 0x500, limit: 0x17, ..Default::default() };
        s.idt = Dtable { base: 0x520, limit: 0x7, ..Default::default() };
        cpu.set_sregs(&s);
        // Identity-map the first 1 GiB with 2 MiB pages at 0x9000/0xa000/0xb000.
        mem.write(0x9000, &(0xa003u64).to_le_bytes());
        mem.write(0xa000, &(0xb003u64).to_le_bytes());
        for i in 0..512u64 {
            mem.write(0xb000 + i * 8, &((i << 21) | 0x83).to_le_bytes());
        }
        cpu.write_cr(3, 0x9000).unwrap();
        cpu.set_msr(0xc000_0080, 1 << 8, 0).unwrap(); // EFER.LME
        cpu.write_cr(0, 0x8000_0031).unwrap(); // PG|PE|NE|ET|MP
        cpu.set_regs(&Regs { rip, rsp: 0x8ff0, rflags: 0x2, ..Default::default() });
    }

    fn run_steps(cpu: &mut X86Cpu, mem: &mut TestMem, n: usize) {
        let mut bus = mem.bus();
        for _ in 0..n {
            let mut ex = Exec::new(cpu, &mut bus, 1_000_000);
            match ex.step() {
                Ok(StepDone::Done) => {}
                other => panic!("unexpected step result: {:?}", other.err()),
            }
        }
    }

    #[test]
    fn long_mode_basic_alu_and_mov() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        // mov rax, 5; add rax, 7; mov rcx, rax; ret
        let code: [u8; 14] = [
            0x48, 0xb8, 5, 0, 0, 0, 0, 0, 0, 0, // mov rax, 5
            0x48, 0x83, 0xc0, 0x07, // add rax, 7
        ];
        mem.write(0x1000, &code);
        mem.write(0x100e, &[0x48, 0x89, 0xc1]); // mov rcx, rax
        mem.write(0x1011, &[0x90]); // nop
        run_steps(&mut cpu, &mut mem, 4);
        assert_eq!(cpu.regs[RAX], 12);
        assert_eq!(cpu.regs[RCX], 12);
        assert_eq!(cpu.rip, 0x1012);
    }

    #[test]
    fn rip_relative_with_immediate_uses_next_rip() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        // mov qword ptr [rip+0x10], 0x1234  (48 c7 05 10 00 00 00 34 12 00 00)
        // The instruction is 11 bytes, so next RIP = 0x100b and the store lands at 0x101b.
        mem.write(0x1000, &[0x48, 0xc7, 0x05, 0x10, 0x00, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00]);
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(u64::from_le_bytes(mem.read(0x101b, 8).try_into().unwrap()), 0x1234);
    }

    #[test]
    fn lea_rip_relative_lands_on_target() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        // lea rsi, [rip+0x936166] -> next RIP 0x1007 + disp
        mem.write(0x1000, &[0x48, 0x8d, 0x35, 0x66, 0x61, 0x93, 0x00]);
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(cpu.regs[RSI], 0x1007 + 0x936166);
    }

    #[test]
    fn byte_registers_aliases_and_rex() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        cpu.regs[RAX] = 0x1122_3344_5566_7788;
        cpu.regs[RSP] = 0x4000;
        // setne al ; setne ah (via 0f 95 c4 without REX)
        mem.write(0x1000, &[0x0f, 0x95, 0xc0, 0x0f, 0x95, 0xc4]);
        cpu.rflags &= !ZF;
        run_steps(&mut cpu, &mut mem, 2);
        assert_eq!(cpu.regs[RAX] & 0xff, 1);
        assert_eq!((cpu.regs[RAX] >> 8) & 0xff, 1);
        assert_eq!(cpu.regs[RSP], 0x4000, "byte ops must not clobber RSP");
    }

    #[test]
    fn movsxd_and_cpuid_subleaf() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        cpu.regs[RDX] = 0x0000_0000_ffff_fffe;
        // movsxd rax, edx
        mem.write(0x1000, &[0x48, 0x63, 0xc2]);
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(cpu.regs[RAX], 0xffff_ffff_ffff_fffe);

        // Subleaf-indexed CPUID must not fall back to subleaf 0.
        let hv = TcgX86::open().unwrap();
        let table = hv.supported_cpuid().unwrap();
        cpu.cpuid = table;
        let l4_0 = cpu.cpuid(4, 0);
        assert_ne!(l4_0[0] & 0x1f, 0);
        let l4_9 = cpu.cpuid(4, 9);
        assert_eq!(l4_9, [0, 0, 0, 0], "beyond the last cache subleaf must be zero");
    }

    #[test]
    fn push_pop_and_call_ret() {
        let mut mem = TestMem::new(1 << 20);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        cpu.regs[RSP] = 0x4000;
        // call 0x1000+... ; use call rel32 to 0x2000
        let rel: i32 = 0x2000 - (0x1000 + 5);
        let mut code = vec![0xe8];
        code.extend_from_slice(&rel.to_le_bytes());
        mem.write(0x1000, &code);
        // at 0x2000: mov rax, [rsp] ; ret
        mem.write(0x2000, &[0x48, 0x8b, 0x04, 0x24, 0xc3]);
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(cpu.rip, 0x2000);
        assert_eq!(cpu.regs[RSP], 0x3ff8);
        assert_eq!(u64::from_le_bytes(mem.read(0x3ff8, 8).try_into().unwrap()), 0x1005, "call must push the return address");
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(cpu.regs[RAX], 0x1005);
        run_steps(&mut cpu, &mut mem, 1);
        assert_eq!(cpu.rip, 0x1005);
        assert_eq!(cpu.regs[RSP], 0x4000);
    }

    #[test]
    fn paging_maps_direct_map_and_faults_unmapped() {
        let mut mem = TestMem::new(1 << 22);
        let mut cpu = X86Cpu::new(0, 2_000_000);
        enter_long_mode(&mut cpu, &mut mem, 0x1000);
        let mut bus = mem.bus();
        // Identity mapping: 0x1000 is writable and readable.
        cpu.write_linear(&mut bus, 0x2000, 8, 0xdead_beef_cafe).unwrap();
        assert_eq!(cpu.read_linear(&mut bus, 0x2000, 8).unwrap(), 0xdead_beef_cafe);
        // Unmapped high address (PML4 entry absent) must page-fault.
        let err = cpu.write_linear(&mut bus, 0xffff_8880_0000_0000, 8, 1).unwrap_err();
        assert!(matches!(err, Stop::Exception { vector: EX_PF, .. }));
    }

    #[test]
    fn cpuid_machine_has_no_kvm_paravirt_or_avx() {
        let hv = TcgX86::open().unwrap();
        let t = hv.supported_cpuid().unwrap();
        assert!(!t.iter().any(|e| e.function == 0x4000_0000), "no KVM paravirt leaves");
        let l1 = t.iter().find(|e| e.function == 1).unwrap();
        assert_eq!(l1.ecx & (1 << 21), 0, "x2APIC must be cleared (xAPIC only)");
        assert_eq!(l1.ecx & (1 << 24), 0, "TSC-deadline must be cleared");
        assert_eq!(l1.ecx & (1 << 28), 0, "AVX must be cleared");
    }

    #[test]
    fn hv_vm_create_vcpu_requires_memory_slot() {
        let hv = TcgX86::open().unwrap();
        let vm = hv.create_vm(1 << 20).unwrap();
        assert!(vm.create_vcpu(0).is_err(), "create_vcpu before set_memory_slot must fail");
        let mut buf = vec![0u8; 1 << 20];
        vm.set_memory_slot(MemorySlot {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: 1 << 20,
            userspace_addr: buf.as_mut_ptr() as u64,
            flags: 0,
        })
        .unwrap();
        let mut vcpu = vm.create_vcpu(0).unwrap();
        let st = vcpu.as_x86().unwrap();
        st.set_regs(&Regs { rip: 0x1000, rsp: 0x4000, rax: 0x42, ..Default::default() }).unwrap();
        let r = st.get_regs().unwrap();
        assert_eq!(r.rax, 0x42);
        assert_eq!(r.rip, 0x1000);
    }

}
