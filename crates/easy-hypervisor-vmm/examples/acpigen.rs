fn main(){
    // Call the lib's acpi builder (std) to emit a known-good RSDP + tables for 1 cpu, no mmio devs.
    let b = easy_hypervisor_vmm::acpi::build(1, 0, &[]);
    println!("RSDP_LEN={}", b.rsdp.len());
    println!("TABLES_LEN={}", b.tables.len());
    print!("RSDP="); for x in &b.rsdp { print!("{:02x}",x); } println!();
    print!("TABLES="); for x in &b.tables { print!("{:02x}",x); } println!();
}
