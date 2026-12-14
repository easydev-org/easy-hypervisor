fn main(){
    // Emit a known-good ACPI set including a virtio-mmio device at 0xF0000000 (GSI 11) so FreeBSD
    // discovers the blk transport via the DSDT (_HID LNRO0005), like qemu/ehyp-KVM does.
    let dev = easy_hypervisor_vmm::acpi::MmioDev { uid: 0, addr: 0xF000_0000, len: 0x200, gsi: 11 };
    let b = easy_hypervisor_vmm::acpi::build(1, 0, &[dev]);
    println!("RSDP_LEN={}", b.rsdp.len());
    println!("TABLES_LEN={}", b.tables.len());
    print!("RSDP="); for x in &b.rsdp { print!("{:02x}",x); } println!();
    print!("TABLES="); for x in &b.tables { print!("{:02x}",x); } println!();
}
