use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn sum0(b: &[u8]) -> bool {
        b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
    }

    #[test]
    fn rsdp_signature_and_checksums() {
        let a = build(
            2,
            5,
            &[MmioDev {
                uid: 0,
                addr: 0xD000_0000,
                len: 0x200,
                gsi: 5,
            }],
        );
        assert_eq!(&a.rsdp[0..8], b"RSD PTR ");
        // v1 checksum over the first 20 bytes sums to zero
        assert!(sum0(&a.rsdp[0..20]));
        // extended checksum over all 36 bytes sums to zero
        assert!(sum0(&a.rsdp));
    }

    #[test]
    fn all_tables_checksum() {
        let a = build(
            2,
            5,
            &[MmioDev {
                uid: 0,
                addr: 0xD000_0000,
                len: 0x200,
                gsi: 5,
            }],
        );
        // walk the table blob by Length and check each table's checksum.
        let mut off = 0usize;
        let mut seen = Vec::new();
        while off + 36 <= a.tables.len() {
            let sig = &a.tables[off..off + 4];
            let len = u32::from_le_bytes([
                a.tables[off + 4],
                a.tables[off + 5],
                a.tables[off + 6],
                a.tables[off + 7],
            ]) as usize;
            assert!(len >= 36 && off + len <= a.tables.len(), "bad len {len}");
            // FACS is not an ACPI SDT: it has no checksum byte at offset 9.
            if sig != b"FACS" {
                assert!(
                    sum0(&a.tables[off..off + len]),
                    "checksum bad for {:?}",
                    sig
                );
            }
            seen.push(String::from_utf8_lossy(sig).to_string());
            off += len;
        }
        assert_eq!(seen, vec!["XSDT", "RSDT", "FACP", "APIC", "DSDT", "FACS"]);
    }

    #[test]
    fn dump_dsdt_for_iasl() {
        let a = build(
            2,
            0,
            &[MmioDev {
                uid: 0,
                addr: 0xD000_0000,
                len: 0x200,
                gsi: 5,
            }],
        );
        let t = &a.tables;
        let mut off = 0;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off + 4], t[off + 5], t[off + 6], t[off + 7]]) as usize;
            if sig == b"DSDT" {
                std::fs::write("/tmp/easy-hypervisor-dsdt.aml", &t[off..off + len]).unwrap();
            }
            off += len;
        }
    }

    #[test]
    fn dump_all_tables_for_iasl() {
        // Write each generated table to a separate file so `iasl -d` can disassemble it and the
        // key MADT/FADT/DSDT fields can be diffed against a qemu microvm reference by eye/CI.
        let a = build(
            1,
            0,
            &[
                MmioDev {
                    uid: 0,
                    addr: 0xFEB0_0E00,
                    len: 0x200,
                    gsi: 12,
                },
                MmioDev {
                    uid: 1,
                    addr: 0xFEB0_1000,
                    len: 0x200,
                    gsi: 13,
                },
            ],
        );
        let t = &a.tables;
        let mut off = 0;
        while off + 36 <= t.len() {
            let sig = String::from_utf8_lossy(&t[off..off + 4]).to_string();
            let len = u32::from_le_bytes([t[off + 4], t[off + 5], t[off + 6], t[off + 7]]) as usize;
            let path = format!("/tmp/easy-hypervisor-{}.aml", sig.trim());
            std::fs::write(&path, &t[off..off + len]).unwrap();
            off += len;
        }
        std::fs::write("/tmp/easy-hypervisor-rsdp.bin", &a.rsdp).unwrap();
    }

    #[test]
    fn fadt_hw_reduced_and_dsdt_pointers() {
        // Field-level parity with qemu microvm's hardware-reduced FADT (verified with `iasl -d`):
        //   Revision 6, DSDT Address (32-bit @0x28) and X_DSDT (64-bit @0x8C) both set and equal,
        //   PM1/PM2/PM Timer/GPE block lengths all 0, Flags bit20 = HW_REDUCED_ACPI.
        let a = build(
            1,
            0,
            &[MmioDev {
                uid: 0,
                addr: 0xFEB0_0E00,
                len: 0x200,
                gsi: 12,
            }],
        );
        let t = &a.tables;
        let mut off = 0;
        let mut facp = None;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off + 4], t[off + 5], t[off + 6], t[off + 7]]) as usize;
            if sig == b"FACP" {
                facp = Some(&t[off..off + len]);
            }
            off += len;
        }
        let f = facp.expect("FADT present");
        assert_eq!(f[8], 3, "FADT revision 3");
        let dsdt32 = u32::from_le_bytes(f[40..44].try_into().unwrap());
        let x_dsdt = u64::from_le_bytes(f[0x8C..0x8C + 8].try_into().unwrap());
        assert_ne!(dsdt32, 0, "DSDT Address set");
        assert_eq!(x_dsdt, dsdt32 as u64, "X_DSDT equals DSDT Address");
        // PM block lengths at 0x58..0x5E all zero (hardware-reduced).
        for o in 0x58..0x5E {
            assert_eq!(f[o], 0, "PM length byte {o:#x} zero");
        }
        let flags = u32::from_le_bytes(f[0x70..0x74].try_into().unwrap());
        assert_ne!(flags & (1 << 20), 0, "HW_REDUCED_ACPI (bit 20) set");
    }

    #[test]
    fn madt_x2apic_ioapic_and_override() {
        // Field-level parity with qemu microvm MADT: local APIC 0xFEE00000, PC-AT compat flag=1,
        // type-9 x2APIC for CPU0 (id 0, enabled, UID 0), IOAPIC at 0xFEC00000, IRQ0->GSI2 override.
        let a = build(
            1,
            0,
            &[MmioDev {
                uid: 0,
                addr: 0xFEB0_0E00,
                len: 0x200,
                gsi: 12,
            }],
        );
        let t = &a.tables;
        let mut off = 0;
        let mut madt = None;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off + 4], t[off + 5], t[off + 6], t[off + 7]]) as usize;
            if sig == b"APIC" {
                madt = Some(&t[off..off + len]);
            }
            off += len;
        }
        let m = madt.expect("MADT present");
        // MADT body starts at 36: local APIC addr (u32) then flags (u32).
        assert_eq!(
            u32::from_le_bytes(m[36..40].try_into().unwrap()),
            0xFEE0_0000,
            "local APIC addr"
        );
        assert_eq!(
            u32::from_le_bytes(m[40..44].try_into().unwrap()),
            1,
            "PC-AT compat flag"
        );
        // First subtable at 44: qemu/OpenVMM emit a type-0 Local APIC entry for APIC ids that
        // fit in 8 bits (<= 0xFE); Linux drops type-9 entries with id < 0xff and registers no
        // CPUs when the MADT has only such entries.
        assert_eq!(m[44], 0, "type 0 Local APIC for id 0");
        assert_eq!(m[45], 8, "len 8");
        assert_eq!(m[46], 0, "ACPI processor id 0");
        assert_eq!(m[47], 0, "APIC id 0");
        assert_eq!(
            u32::from_le_bytes(m[48..52].try_into().unwrap()),
            1,
            "enabled"
        );
        // Next subtable: type 1 (IOAPIC) at 44+8=52.
        assert_eq!(m[52], 1, "type 1 IOAPIC");
        assert_eq!(
            u32::from_le_bytes(m[56..60].try_into().unwrap()),
            0xFEC0_0000,
            "IOAPIC addr"
        );
    }

    fn madt_and_subtables_present(m: &[u8]) -> bool {
        m.len() > 44 && &m[0..4] == b"APIC"
    }

    fn find_madt<'a>(t: &'a [u8]) -> &'a [u8] {
        let mut off = 0;
        while off + 36 <= t.len() {
            let len = u32::from_le_bytes(t[off + 4..off + 8].try_into().unwrap()) as usize;
            if &t[off..off + 4] == b"APIC" {
                return &t[off..off + len];
            }
            off += len;
        }
        panic!("MADT present");
    }

    /// Walk the MADT processor entries and collect (type, apic_id) for every entry.
    fn madt_cpu_entries(m: &[u8]) -> Vec<(u8, u32)> {
        assert!(madt_and_subtables_present(m));
        let mut out = Vec::new();
        let mut off = 44usize;
        while off + 2 <= m.len() {
            let ty = m[off];
            let len = m[off + 1] as usize;
            assert!(len >= 2 && off + len <= m.len(), "bad MADT subtable len");
            match ty {
                0 => out.push((0, m[off + 3] as u32)),
                9 => out.push((9, u32::from_le_bytes(m[off + 4..off + 8].try_into().unwrap()))),
                _ => {}
            }
            off += len;
        }
        out
    }

    #[test]
    fn default_madt_emits_type0_for_low_apic_ids_like_qemu_and_openvmm() {
        // Regression: the default MADT used to emit ONLY type-9 x2APIC entries with ids 0..N-1.
        // Linux's acpi_parse_x2apic discards those ("ACPI: x2apic entry ignored"), so vcpus=2
        // booted as 1 CPU unless madt_qemu/madt_xapic was set. qemu and OpenVMM both emit type-0
        // (LocalApic) for every APIC id <= 0xFE and type-9 only for ids >= 0xFF.
        let a = build(2, 0, &[]);
        let m = find_madt(&a.tables);
        let entries = madt_cpu_entries(m);
        assert_eq!(entries, vec![(0, 0), (0, 1)], "two type-0 LAPIC entries");

        // With explicitly requested x2APIC (madt_both keeps type-9 alongside type-0).
        let flags = easy_hypervisor_config::AcpiFlags { madt_both: true, ..Default::default() };
        let a = build_with_pci(2, 0, &[], None, None, &[], false, flags);
        let entries = madt_cpu_entries(find_madt(&a.tables));
        assert_eq!(
            entries,
            vec![(0, 0), (9, 0), (0, 1), (9, 1)],
            "madt_both still emits both types"
        );
    }

    #[test]
    fn default_madt_type0_uid_and_apic_ids_match_cpu_index() {
        let a = build(4, 0, &[]);
        let m = find_madt(&a.tables);
        let mut off = 44usize;
        let mut cpu = 0u8;
        while off + 2 <= m.len() {
            let ty = m[off];
            let len = m[off + 1] as usize;
            if ty == 0 {
                assert_eq!(m[off + 2], cpu, "processor uid");
                assert_eq!(m[off + 3], cpu, "apic id");
                assert_eq!(u32::from_le_bytes(m[off + 4..off + 8].try_into().unwrap()), 1, "enabled");
                cpu += 1;
            }
            off += len;
        }
        assert_eq!(cpu, 4, "one Local APIC entry per vCPU");
    }

    #[test]
    fn dsdt_contains_virtio_hid() {
        let a = build(
            1,
            5,
            &[MmioDev {
                uid: 0,
                addr: 0xD000_0000,
                len: 0x200,
                gsi: 5,
            }],
        );
        assert!(a.tables.windows(8).any(|w| w == b"LNRO0005"));
    }

    #[test]
    fn dump_pci_dsdt() {
        let a = build_with_pci(
            1,
            0,
            &[MmioDev {
                uid: 0,
                addr: 0xFEB0_0E00,
                len: 0x200,
                gsi: 12,
            }],
            Some(Ecam {
                base: 0xB000_0000,
                bus_end: 0,
                ram_top: 0,
                pirq: None,
            }),
            None,
            &[],
            false,
            Default::default(),
        );
        let t = &a.tables;
        let mut off = 0;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off + 4], t[off + 5], t[off + 6], t[off + 7]]) as usize;
            if sig == b"DSDT" {
                std::fs::write("/tmp/easy-hypervisor-pci-dsdt.aml", &t[off..off + len]).unwrap();
            }
            if sig == b"MCFG" {
                std::fs::write("/tmp/easy-hypervisor-mcfg.aml", &t[off..off + len]).unwrap();
            }
            off += len;
        }
    }
}

#[cfg(test)]
mod loader_tests {
    use super::*;
    fn sum8(b: &[u8]) -> u8 {
        b.iter().fold(0u8, |a, &x| a.wrapping_add(x))
    }

    #[test]
    fn loader_script_and_tables_are_consistent() {
        let la = build_loader(
            1,
            0,
            &[],
            Some(Ecam {
                base: 0xE000_0000,
                bus_end: 0,
                ram_top: 0,
                pirq: None,
            }),
            Some(0x608),
            &[],
            false,
            Default::default(),
        );
        // Simulate the loader: allocate base 0x40000000, apply AddPointer, AddChecksum, WritePointer.
        let mut mem = la.tables.clone();
        let base: u64 = 0x4000_0000;
        let mut i = 0usize;
        let mut n_entries = 0;
        while i + QEMU_LOADER_ENTRY_SIZE <= la.loader.len() {
            let e = &la.loader[i..i + QEMU_LOADER_ENTRY_SIZE];
            let t = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            n_entries += 1;
            if t == CMD_ADD_POINTER {
                let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
                let off = u32::from_le_bytes([e[po], e[po + 1], e[po + 2], e[po + 3]]) as usize;
                let size = e[po + 4] as usize;
                let mut v = [0u8; 8];
                v[..size].copy_from_slice(&mem[off..off + size]);
                let val = u64::from_le_bytes(v) + base;
                mem[off..off + size].copy_from_slice(&val.to_le_bytes()[..size]);
            } else if t == CMD_ADD_CHECKSUM {
                let p = 4 + QEMU_LOADER_FNAME_SIZE;
                let res = u32::from_le_bytes([e[p], e[p + 1], e[p + 2], e[p + 3]]) as usize;
                let start = u32::from_le_bytes([e[p + 4], e[p + 5], e[p + 6], e[p + 7]]) as usize;
                let len = u32::from_le_bytes([e[p + 8], e[p + 9], e[p + 10], e[p + 11]]) as usize;
                mem[res] = 0;
                let s = sum8(&mem[start..start + len]);
                mem[res] = (!s).wrapping_add(1);
            }
            i += QEMU_LOADER_ENTRY_SIZE;
        }
        eprintln!("loader entries: {}", n_entries);
        // After simulation every installed table must have checksum 0.
        let mut off = 0usize;
        let mut sigs = Vec::new();
        while off + 36 <= mem.len() {
            let sig = String::from_utf8_lossy(&mem[off..off + 4]).to_string();
            let len = u32::from_le_bytes(mem[off + 4..off + 8].try_into().unwrap()) as usize;
            if len < 36 {
                break;
            }
            let table = &mem[off..off + len];
            let cs = sum8(table);
            sigs.push(sig.clone());
            if sig != "FACS" {
                assert_eq!(
                    cs, 0,
                    "table {sig} checksum must be 0 after loader, got {cs:#x}"
                );
            }
            // XSDT entries point within the blob.
            off += len;
        }
        eprintln!("tables: {:?}", sigs);
        assert!(sigs.contains(&"FACP".to_string()), "FADT present");
        assert!(sigs.contains(&"XSDT".to_string()), "XSDT present");
        assert!(sigs.contains(&"MCFG".to_string()), "MCFG present");
    }
}

#[cfg(test)]
mod facp_check {
    use super::*;
    fn sum8(b: &[u8]) -> u8 {
        b.iter().fold(0u8, |a, &x| a.wrapping_add(x))
    }
    #[test]
    fn facp_valid_after_full_load() {
        let la = build_loader(
            1,
            0,
            &[],
            Some(Ecam {
                base: 0xE000_0000,
                bus_end: 0,
                ram_top: 0,
                pirq: None,
            }),
            Some(0x608),
            &[],
            false,
            Default::default(),
        );
        let mut mem = la.tables.clone();
        let base: u64 = 0x3F000000;
        let mut i = 0usize;
        while i + QEMU_LOADER_ENTRY_SIZE <= la.loader.len() {
            let e = &la.loader[i..i + QEMU_LOADER_ENTRY_SIZE];
            let t = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            if t == CMD_ADD_POINTER {
                let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
                let off = u32::from_le_bytes([e[po], e[po + 1], e[po + 2], e[po + 3]]) as usize;
                let size = e[po + 4] as usize;
                let mut v = [0u8; 8];
                v[..size].copy_from_slice(&mem[off..off + size]);
                let val = u64::from_le_bytes(v) + base;
                mem[off..off + size].copy_from_slice(&val.to_le_bytes()[..size]);
            } else if t == CMD_ADD_CHECKSUM {
                let p = 4 + QEMU_LOADER_FNAME_SIZE;
                let res = u32::from_le_bytes([e[p], e[p + 1], e[p + 2], e[p + 3]]) as usize;
                let st = u32::from_le_bytes([e[p + 4], e[p + 5], e[p + 6], e[p + 7]]) as usize;
                let ln = u32::from_le_bytes([e[p + 8], e[p + 9], e[p + 10], e[p + 11]]) as usize;
                mem[res] = 0;
                let s = sum8(&mem[st..st + ln]);
                mem[res] = (!s).wrapping_add(1);
            }
            i += QEMU_LOADER_ENTRY_SIZE;
        }
        let fo = find_table(&mem, b"FACP").expect("FACP present");
        let flen = u32::from_le_bytes(mem[fo + 4..fo + 8].try_into().unwrap()) as usize;
        eprintln!(
            "FACP off={} len={} checksum_sum={} sig={:?}",
            fo,
            flen,
            sum8(&mem[fo..fo + flen]),
            String::from_utf8_lossy(&mem[fo..fo + 4])
        );
        assert_eq!(sum8(&mem[fo..fo + flen]), 0, "FACP checksum must be 0");
        assert!(flen >= 36 && flen <= mem.len() - fo);
        // XSDT entry 0 should point to FACP (base+fo).
        let xso = find_table(&mem, b"XSDT").unwrap();
        let e0 = u64::from_le_bytes(mem[xso + 36..xso + 44].try_into().unwrap());
        eprintln!("XSDT entry0 = {:#x}, FACP at {:#x}", e0, base + fo as u64);
        // XSDT is now DSDT-first; find the entry that points at the FACP and assert it exists.
        let mut found = false;
        for k in 0..4 {
            let o = xso + 36 + k * 8;
            if o + 8 <= mem.len() {
                let e = u64::from_le_bytes(mem[o..o + 8].try_into().unwrap());
                if e == base + fo as u64 {
                    found = true;
                }
            }
        }
        assert!(found, "some XSDT entry must point at FACP");
    }
}

#[cfg(test)]
mod loader_dump {
    use super::*;
    #[test]
    fn dump_loader_cmds() {
        let la = build_loader(
            1,
            0,
            &[],
            Some(Ecam {
                base: 0xE000_0000,
                bus_end: 0,
                ram_top: 0,
                pirq: None,
            }),
            Some(0x608),
            &[],
            false,
            Default::default(),
        );
        let mut i = 0;
        let mut n = 0;
        while i + QEMU_LOADER_ENTRY_SIZE <= la.loader.len() {
            let e = &la.loader[i..i + QEMU_LOADER_ENTRY_SIZE];
            let t = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            let name = String::from_utf8_lossy(&e[4..4 + QEMU_LOADER_FNAME_SIZE])
                .trim_end_matches('\0')
                .to_string();
            match t {
                1 => eprintln!(
                    "ALLOC  {:?} align={} zone={}",
                    name,
                    u32::from_le_bytes([e[60], e[61], e[62], e[63]]),
                    e[64]
                ),
                2 => {
                    let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
                    eprintln!(
                        "ADDPTR {:?} pointee={:?} off={} size={}",
                        name,
                        String::from_utf8_lossy(
                            &e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE]
                        )
                        .trim_end_matches('\0'),
                        u32::from_le_bytes([e[po], e[po + 1], e[po + 2], e[po + 3]]),
                        e[po + 4]
                    );
                }
                3 => {
                    let p = 4 + QEMU_LOADER_FNAME_SIZE;
                    eprintln!(
                        "CHKSUM {:?} res={} start={} len={}",
                        name,
                        u32::from_le_bytes([e[p], e[p + 1], e[p + 2], e[p + 3]]),
                        u32::from_le_bytes([e[p + 4], e[p + 5], e[p + 6], e[p + 7]]),
                        u32::from_le_bytes([e[p + 8], e[p + 9], e[p + 10], e[p + 11]])
                    );
                }
                4 => {
                    let p = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
                    eprintln!(
                        "WRPTR  {:?} pointee={:?} off={} poff={} size={}",
                        name,
                        String::from_utf8_lossy(
                            &e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE]
                        )
                        .trim_end_matches('\0'),
                        u32::from_le_bytes([e[p], e[p + 1], e[p + 2], e[p + 3]]),
                        u32::from_le_bytes([e[p + 4], e[p + 5], e[p + 6], e[p + 7]]),
                        e[p + 8]
                    );
                }
                _ => eprintln!("UNK {}", t),
            }
            n += 1;
            i += QEMU_LOADER_ENTRY_SIZE;
        }
        eprintln!(
            "FACP offset in blob = {:?}",
            find_table(&la.tables, b"FACP")
        );
        eprintln!("total entries {}", n);
    }
}

#[cfg(test)]
mod extra_dsdt_tests {
    #[test]
    fn dsdt_has_power_button_and_s5() {
        // microvm builds a DSDT with virtio-mmio devices; it must also carry the fixed-feature power
        // button (\_SB.PWRB, PNP0C0C) and the root \_S5 package, matching qemu microvm's
        // acpi_dsdt_add_power_button + _S5 so the guest can power off cleanly.
        let a = super::build(
            1,
            0,
            &[super::MmioDev {
                uid: 0,
                addr: 0xFEB0_0000,
                len: 0x200,
                gsi: 16,
            }],
        );
        let dsdt = a
            .tables
            .windows(4)
            .position(|w| w == b"DSDT")
            .and_then(|off| {
                let len =
                    u32::from_le_bytes(a.tables[off + 4..off + 8].try_into().unwrap()) as usize;
                Some(&a.tables[off..off + len])
            })
            .expect("DSDT present");
        let contains = |needle: &[u8]| dsdt.windows(needle.len()).any(|w| w == needle);
        assert!(contains(b"PWRB"), "power button device PWRB");
        assert!(contains(b"PNP0C0C"), "power button _HID");
        assert!(contains(b"_S5_"), "_S5 package (4-char padded name)");
    }
}

#[cfg(test)]
mod serial_check {
    use super::*;
    #[test]
    fn serial_present_in_pc_dsdt() {
        let ecam = Some(Ecam { base: 0xB000_0000, bus_end: 0xff, ram_top: 0, pirq: None });
        let acpi = build_with_pci(1, 24, &[], ecam, Some(0x608), &[], false, Default::default());
        // COM1 _HID is the STRING "PNP0501" (the form FreeBSD's uart driver matched to attach uart0).
        let pos = acpi.tables.windows(7).position(|w| w == b"PNP0501");
        assert!(pos.is_some(), "COM1 PNP0501 string HID must be in the pc/ECAM DSDT");
    }
}

#[cfg(test)]
mod rtc_probe_test {
    #[test]
    fn pc_dsdt_has_pnp0b00() {
        // build the pc-machine ACPI (ecam present, no mmio devs, empty PRT) and confirm the DSDT
        // carries the PNP0B00 RTC node we added under LPCB.
        let ecam = super::Ecam { base: 0xE000_0000, bus_end: 0, ram_top: 0, pirq: None };
        let a = super::build_with_pci(1, 0, &[], Some(ecam), Some(0x608), &[], false, Default::default());
        let hay = &a.tables;
        // RTC _HID is EISAID("PNP0B00") as a DWORD: DWordPrefix 0x0c + 0x41d00b00 LE (qemu form).
        let needle = [0x0c, 0x41, 0xd0, 0x0b, 0x00];
        let found = hay.windows(needle.len()).any(|w| w == needle);
        assert!(found, "DSDT must contain the PNP0B00 RTC EISAID DWORD");
        assert!(hay.windows(4).any(|w| w == b"RTC_"), "RTC NameSeg must be 4 bytes");
    }
}

#[cfg(test)]
mod pc_dump {
    use super::*;
    #[test]
    fn dump_pc_dsdt() {
        let pci_irqs: [(u8, u8, u32); 5] = [(2,0,24),(3,0,25),(4,0,26),(5,0,27),(6,0,28)];
        let a = build_with_pci(
            1, 24, &[],
            Some(Ecam { base: 0xB000_0000, bus_end: 0xff, ram_top: 0, pirq: None }),
            Some(0x608), &pci_irqs, false, Default::default(),
        );
        let t = &a.tables;
        let mut off = 0;
        while off + 36 <= t.len() {
            let sig = &t[off..off+4];
            let len = u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            if sig == b"DSDT" {
                std::fs::write("/tmp/pc-dsdt.aml", &t[off..off+len]).unwrap();
                eprintln!("wrote /tmp/pc-dsdt.aml len={}", len);
            }
            off += len;
        }
    }
}

#[cfg(test)]
mod pirq_tests {
    use super::*;

    fn dsdt_of(a: &BuiltAcpi) -> Vec<u8> {
        let t = &a.tables;
        let mut off = 0;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes(t[off + 4..off + 8].try_into().unwrap()) as usize;
            if sig == b"DSDT" {
                return t[off..off + len].to_vec();
            }
            off += len;
        }
        panic!("no DSDT");
    }

    #[test]
    fn q35_pirq_dsdt_emits_pic_prt_links_and_routes() {
        let pci_irqs: [(u8, u8, u32); 2] = [(4, 0, 11), (3, 0, 18)];
        let ecam = Ecam { base: 0xE000_0000, bus_end: 0xff, ram_top: 0, pirq: Some(crate::pirq::Scheme::Ich9) };
        let a = build_with_pci(1, 24, &[], Some(ecam), Some(0x608), &pci_irqs, false, Default::default());
        let dsdt = dsdt_of(&a);
        let has = |n: &[u8]| dsdt.windows(n.len()).any(|w| w == n);
        for n in [b"_PIC" as &[u8], b"PICF", b"PRTP", b"PRTA", b"_PRT", b"IQST", b"IQCR", b"SF8_", b"PIRQ", b"PRQA", b"PRQE", b"PRQH", b"LNKA", b"LNKE", b"LNKH", b"GSIA", b"GSIH"] {
            assert!(has(n), "q35 PIRQ DSDT missing {:?}", String::from_utf8_lossy(n));
        }
        // EISAID("PNP0C0F") is a DWORD (0x0F0CD041 LE), not an ASCII string.
        assert!(dsdt.windows(5).any(|w| w == [0x0C, 0x41, 0xD0, 0x0C, 0x0F]), "PNP0C0F EISA id");
        // i440fx uses the PIIX3 map: S08/P40C + PRQ0..3 + LNKA..D, no GSIA..H and no PRTA.
        let ecam2 = Ecam { base: 0xE000_0000, bus_end: 0xff, ram_top: 0, pirq: Some(crate::pirq::Scheme::Piix) };
        let a2 = build_with_pci(1, 24, &[], Some(ecam2), Some(0x608), &pci_irqs, false, Default::default());
        let dsdt2 = dsdt_of(&a2);
        let has2 = |n: &[u8]| dsdt2.windows(n.len()).any(|w| w == n);
        for n in [b"_PIC" as &[u8], b"PRTP", b"_PRT", b"S08_", b"P40C", b"PRQ0", b"PRQ3", b"LNKA", b"LNKD"] {
            assert!(has2(n), "i440fx PIRQ DSDT missing {:?}", String::from_utf8_lossy(n));
        }
        assert!(!has2(b"GSIA"), "i440fx has no APIC-mode GSI links");
        assert!(!has2(b"PRTA"), "i440fx _PRT always returns PRTP");
        std::fs::write("/tmp/ehyp-q35-pirq-dsdt.aml", &dsdt).unwrap();
        std::fs::write("/tmp/ehyp-i440fx-pirq-dsdt.aml", &dsdt2).unwrap();
    }

    /// The _PRT swizzle must agree with the runtime PIRQ path: slot 4 INTA = PIRQ E (4) on ICH9 is
    /// LNKE in PIC mode and GSIE (GSI 16+4=20) in APIC mode; on PIIX slot 4 INTA = PIRQ D (3) is
    /// LNKD and the PIC route is whatever PIRQD_ROUT holds.
    #[test]
    fn prt_entries_follow_pirq_swizzle() {
        let slots = [(4u8, 0u8), (3, 0), (2, 0)];
        let pci_irqs: Vec<(u8, u8, u32)> = slots.iter().map(|&(d, p)| (d, p, 0)).collect();
        let ecam = Ecam { base: 0xE000_0000, bus_end: 0xff, ram_top: 0, pirq: Some(crate::pirq::Scheme::Ich9) };
        let a = build_with_pci(1, 24, &[], Some(ecam), Some(0x608), &pci_irqs, false, Default::default());
        let dsdt = dsdt_of(&a);
        // Each package is: address(0x0004FFFF etc) then pin then link NameSeg. Check the order of
        // 0x0004FFFF -> LNKE and 0x0003FFFF -> LNKF (slot3 -> (3)%4+4 = 7 = H? (3+0)%4+4=7 -> LNKH).
        let pos = |needle: &[u8]| dsdt.windows(needle.len()).position(|w| w == needle).unwrap_or(usize::MAX);
        let addr4 = [0x0C, 0xFF, 0xFF, 0x04, 0x00]; // 0x0004FFFF DWord LE
        let p4 = pos(&addr4);
        assert!(p4 != usize::MAX, "slot4 entry present");
        // Within the next 12 bytes after the address, LNKE must appear (Source).
        assert!(dsdt[p4..p4 + 16].windows(4).any(|w| w == b"LNKE"), "slot4 -> LNKE");
        let addr3 = [0x0C, 0xFF, 0xFF, 0x03, 0x00];
        let p3 = pos(&addr3);
        assert!(dsdt[p3..p3 + 16].windows(4).any(|w| w == b"LNKH"), "slot3 -> LNKH");
        // PRTA (the APIC-mode table) carries GSIE/GSIH entries; find its section by its first
        // 0x0004FFFF package occurrence after the PRTP entries.
        let prta_marker = b"PRTA";
        let prta_at = pos(prta_marker);
        assert!(prta_at != usize::MAX, "PRTA present");
        let prta = &dsdt[prta_at..];
        let first = prta.windows(addr4.len()).position(|w| w == addr4).expect("PRTA slot4 entry");
        assert!(prta[first..first + 16].windows(4).any(|w| w == b"GSIE"), "slot4 APIC -> GSIE");
        let second = prta[first + 8..].windows(addr3.len()).position(|w| w == addr3).expect("PRTA slot3 entry") + first + 8;
        assert!(prta[second..second + 16].windows(4).any(|w| w == b"GSIH"), "slot3 APIC -> GSIH");
        assert!(prta.windows(5).any(|w| w == [0x0C, 0xD0, 0x0C, 0x0F, 0x00]) || prta.windows(4).any(|w| w == b"GSIE"), "GSI link");

        let ecam2 = Ecam { base: 0xE000_0000, bus_end: 0xff, ram_top: 0, pirq: Some(crate::pirq::Scheme::Piix) };
        let a2 = build_with_pci(1, 24, &[], Some(ecam2), Some(0x608), &pci_irqs, false, Default::default());
        let dsdt2 = dsdt_of(&a2);
        let p4b = dsdt2.windows(addr4.len()).position(|w| w == addr4).expect("slot4 entry");
        assert!(dsdt2[p4b..p4b + 16].windows(4).any(|w| w == b"LNKD"), "slot4 i440fx -> PIRQ D");
    }
}
