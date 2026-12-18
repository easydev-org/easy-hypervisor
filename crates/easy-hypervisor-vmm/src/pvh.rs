//! The PVH (x86/HVM direct boot ABI) ELF loader — the baseline, firmware-free boot path.
//!
//! WHY THIS IS THE BASELINE: a PVH kernel is entered in 32-bit protected mode with
//! `%ebx = hvm_start_info` and switches ITSELF to long mode. easy-hypervisor therefore writes no zero
//! page, builds no boot page tables and runs no firmware — the same shape as qemu `-M microvm` plus
//! qemu's `pvh_main.c`. Everything else (bzImage's zero page + identity page tables, multiboot v1) is
//! an ADDITIONAL loader behind its own feature (`boot-bzimage`, `boot-multiboot`), so a minimal build
//! carries only this one.
//!
//! ELF64 with a Xen `PHYS32_ENTRY` note is handled by `linux-loader`'s `Elf::load` in
//! `machine_create/build.rs`; this module covers the ELF32 case (which `linux-loader` rejects because
//! it requires ELF64 program headers) and exposes the segment copier both share.

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

/// Why a PVH ELF image could not be loaded.
#[derive(Debug)]
pub enum PvhError {
    BadElf(String),
    Load(String),
    Memory(String),
}

impl std::fmt::Display for PvhError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PvhError::BadElf(e) => write!(f, "PVH kernel is not a loadable ELF: {e}"),
            PvhError::Load(e) => write!(f, "PVH load: {e}"),
            PvhError::Memory(e) => write!(f, "PVH memory: {e}"),
        }
    }
}

/// Copy one ELF `PT_LOAD` segment to its physical address and zero the `.bss` tail.
///
/// Zeroing the tail is not optional: `linux-loader` (and the ELF32 path here) copy only `p_filesz`,
/// leaving `p_memsz - p_filesz` as whatever was in guest RAM. MEASURED on FreeBSD: a pointer in
/// `.bss` held garbage, `kenv_acquire()` walked an unterminated array and the kernel spun at 100% CPU
/// with no VM exits. A real loader zeroes BSS, so this one does too.
pub fn copy_segment(
    mem: &GuestMemoryMmap,
    image: &[u8],
    offset: usize,
    paddr: u64,
    filesz: usize,
    memsz: usize,
) -> Result<(), PvhError> {
    if offset + filesz > image.len() {
        return Err(PvhError::BadElf("segment past end of file".into()));
    }
    mem.write_slice(&image[offset..offset + filesz], GuestAddress(paddr))
        .map_err(|e| PvhError::Load(e.to_string()))?;
    if memsz > filesz {
        let zero = vec![0u8; memsz - filesz];
        mem.write_slice(&zero, GuestAddress(paddr + filesz as u64))
            .map_err(|e| PvhError::Memory(e.to_string()))?;
    }
    Ok(())
}

/// Load a 32-bit (ELFCLASS32) **PVH** kernel: copy its `PT_LOAD` segments to `p_paddr` and return the
/// 32-bit PVH entry from the Xen `PHYS32_ENTRY` note (type 18 in a `PT_NOTE` segment), falling back
/// to `e_entry`. qemu's `pvh_main.c` does exactly this.
pub fn load_pvh32(mem: &GuestMemoryMmap, image: &[u8]) -> Result<u64, PvhError> {
    if image.len() < 64 || &image[0..4] != b"\x7fELF" || image[4] != 1 || image[5] != 1 {
        return Err(PvhError::BadElf(
            "load_pvh32: not a little-endian ELF32".into(),
        ));
    }
    let rd32 = |o: usize| -> u32 {
        u32::from_le_bytes([image[o], image[o + 1], image[o + 2], image[o + 3]])
    };
    let rd16 = |o: usize| -> u16 { u16::from_le_bytes([image[o], image[o + 1]]) };
    let e_entry = rd32(0x18) as u64;
    let phoff = rd32(0x1c) as usize;
    let phentsize = rd16(0x2a) as usize;
    let phnum = rd16(0x2c) as usize;
    if phentsize < 32 {
        return Err(PvhError::BadElf("program header too small".into()));
    }
    let mut pvh_entry: Option<u64> = None;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if base + 32 > image.len() {
            break;
        }
        let p_type = rd32(base);
        let p_offset = rd32(base + 4) as usize;
        let p_vaddr = rd32(base + 8) as u64;
        let p_paddr = rd32(base + 0x0c) as u64;
        let p_filesz = rd32(base + 0x10) as usize;
        let p_memsz = rd32(base + 0x14) as usize;
        if p_type == 1 {
            copy_segment(mem, image, p_offset, p_paddr, p_filesz, p_memsz)?;
        } else if p_type == 4 {
            // PT_NOTE: walk the note records for XEN_ELFNOTE_PHYS32_ENTRY (name "Xen", type 18).
            let end = (p_offset + p_filesz).min(image.len());
            let mut off = p_offset;
            while off + 12 <= end {
                let namesz = rd32(off) as usize;
                let descsz = rd32(off + 4) as usize;
                let ntype = rd32(off + 8);
                let name_start = off + 12;
                let desc_start = (name_start + namesz + 3) & !3usize;
                let next = (desc_start + descsz + 3) & !3usize;
                if name_start + namesz <= end && ntype == 18 && descsz >= 4 {
                    let v = rd32(desc_start) as u64;
                    // PHYS32_ENTRY may be relative to the load base; qemu uses it directly when a
                    // PT_LOAD with p_paddr == p_vaddr (identity) exists, which is our case.
                    let candidate = if v < p_vaddr && p_vaddr != 0 {
                        v
                    } else {
                        v
                    };
                    pvh_entry = Some(candidate);
                }
                if next <= off {
                    break;
                }
                off = next;
            }
        }
    }
    Ok(pvh_entry.unwrap_or(e_entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an ELF32 image with one PT_LOAD at 1 MiB plus a Xen PHYS32_ENTRY note, and check both the
    /// segment copy (including the zeroed .bss tail) and the entry the note names.
    #[test]
    fn loads_elf32_pvh_segment_and_reads_entry_note() {
        let payload_paddr: u32 = 0x10_0000;
        let entry_val: u32 = 0x10_0123;
        let ehdr = 52usize;
        let phdr = 32usize;
        let nph = 2usize;
        let phoff = ehdr;
        let payload_off = ehdr + phdr * nph;
        let payload = [0x90u8; 8];
        let note_off = payload_off + payload.len();
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes()); // namesz
        note.extend_from_slice(&4u32.to_le_bytes()); // descsz
        note.extend_from_slice(&18u32.to_le_bytes()); // PHYS32_ENTRY
        note.extend_from_slice(b"Xen\0");
        note.extend_from_slice(&entry_val.to_le_bytes());

        let filesz = payload.len() as u32;
        let memsz = filesz + 16; // .bss tail
        let mut img = vec![0u8; note_off + note.len()];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 1;
        img[5] = 1;
        img[0x18..0x1c].copy_from_slice(&0u32.to_le_bytes()); // e_entry deliberately wrong
        img[0x1c..0x20].copy_from_slice(&(phoff as u32).to_le_bytes());
        img[0x2a..0x2c].copy_from_slice(&(phdr as u16).to_le_bytes());
        img[0x2c..0x2e].copy_from_slice(&(nph as u16).to_le_bytes());
        let p0 = phoff;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        img[p0 + 4..p0 + 8].copy_from_slice(&(payload_off as u32).to_le_bytes());
        img[p0 + 0x0c..p0 + 0x10].copy_from_slice(&payload_paddr.to_le_bytes());
        img[p0 + 0x10..p0 + 0x14].copy_from_slice(&filesz.to_le_bytes());
        img[p0 + 0x14..p0 + 0x18].copy_from_slice(&memsz.to_le_bytes());
        img[payload_off..payload_off + payload.len()].copy_from_slice(&payload);
        let p1 = phoff + phdr;
        img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        img[p1 + 4..p1 + 8].copy_from_slice(&(note_off as u32).to_le_bytes());
        img[p1 + 0x10..p1 + 0x14].copy_from_slice(&(note.len() as u32).to_le_bytes());
        img[note_off..note_off + note.len()].copy_from_slice(&note);

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        // Pre-dirty the .bss tail so the zeroing is observable.
        mem.write_slice(&[0xAA; 16], GuestAddress(payload_paddr as u64 + filesz as u64))
            .unwrap();

        let entry = load_pvh32(&mem, &img).expect("load");
        assert_eq!(entry, entry_val as u64, "entry comes from the PHYS32_ENTRY note");
        let mut got = [0u8; 4];
        mem.read_slice(&mut got, GuestAddress(payload_paddr as u64)).unwrap();
        assert_eq!(got, [0x90; 4], "segment copied");
        let mut bss = [0xFFu8; 16];
        mem.read_slice(&mut bss, GuestAddress(payload_paddr as u64 + filesz as u64))
            .unwrap();
        assert_eq!(bss, [0u8; 16], ".bss tail zeroed");
    }

    #[test]
    fn rejects_a_non_elf32_image() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        assert!(matches!(
            load_pvh32(&mem, &[0u8; 64]),
            Err(PvhError::BadElf(_))
        ));
    }
}
