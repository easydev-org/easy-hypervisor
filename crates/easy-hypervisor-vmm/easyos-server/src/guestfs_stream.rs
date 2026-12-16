//! VFS->region loader + Linux staging used by the easyemu VMM server on easyos.
//!
//! Route-B self-loading: the VMM server fetches its guest (bzImage + disk) from the squashfs rootfs
//! via the fs server using the standard per-client SESSION model (`easyrt::FsSession`). The VMM is
//! handed the fs OPEN endpoint as a capability (manifest `IF_VMM` -> `FS_OPEN_SEND`, endpoint
//! ordinal 0 for this role); `FsSession::open` negotiates a private session whose replies ride a
//! private reply endpoint, so bulk reads are fully isolated from other clients.

use easyrt as e;

const KERNEL_LOAD_GPA: u64 = 0x100000;
const BOOT_PARAMS_GPA: u64 = 0x90000;
const CMDLINE_GPA: u64 = 0x80000;
/// Scratch offset (inside the 256 MiB region) where the raw bzImage is landed before its
/// protected-mode payload is copied down to 0x100000. Above the decompression output window,
/// below the region top.
const BZ_SCRATCH_GPA: u64 = 0x6000000; // 96 MiB

#[inline]
unsafe fn w64(p: *mut u8, off: usize, v: u64) {
    let mut x = v;
    for i in 0..8 {
        core::ptr::write_volatile(p.add(off + i), (x & 0xff) as u8);
        x >>= 8;
    }
}
#[inline]
unsafe fn w32(p: *mut u8, off: usize, v: u32) {
    let b = v.to_le_bytes();
    for i in 0..4 {
        core::ptr::write_volatile(p.add(off + i), b[i]);
    }
}

/// Fetch `path` from the fs server over a per-client session. Returns the mapped buffer (the
/// caller keeps it alive for as long as the copied data is needed) and its length.
///
/// The VMM is granted the fs OPEN endpoint by init (manifest `IF_VMM` -> `FS_OPEN_SEND`); it is
/// the first (and only) Endpoint capability in this role's grant order, so ordinal 0. We open one
/// session and reuse it for every file (bzImage, disk, NetBSD/FreeBSD kernels).
fn read_file(path: &[u8]) -> Option<(e::SharedBuffer, usize)> {
    // base-linux: there is no easyos fs server when the VMM runs as a native host
    // process (the launcher's init provides one only in a full easyos boot). Fall
    // back to reading the path straight off the host filesystem, so a real guest
    // image placed at e.g. /guest/linux.bzImage (or an absolute host path) loads.
    #[cfg(target_os = "linux")]
    {
        if let Some(v) = read_host_file(path) { return Some(v); }
    }
    let _ = path;

    // Resolve the fs server's OPEN/session endpoint BY NAME. init grants the VMM the
    // fs OPEN endpoint tagged with the interface name `fs-open-send`
    // (manifest::iface_name(FS_OPEN_SEND)); capability lookup is by name, so the grant
    // order in the cap table never matters. Open a private session and read the whole
    // file through the standard per-client session API.
    let open_ep = e::endpoint_named(b"fs-open-send")?;
    // The first fs access can race init finishing its last reconcile; retry the whole
    // open+read a few times on a transient failure. But a definitive "no such file"
    // (ERR_NOENT) means the path is absent (e.g. probing for an alternative guest
    // image) — return immediately instead of retrying 128 times.
    for _ in 0..128 {
        if let Some(sess) = e::FsSession::open(open_ep) {
            match sess.try_read_all(path) {
                Ok(v) => return Some(v),
                Err(e::fs::ERR_NOENT) => return None,
                Err(_) => {}
            }
        }
        e::yield_now();
    }
    None
}

/// base-linux: read `path` from the host filesystem into a VMM-owned SharedBuffer.
/// `path` is used verbatim (so "guest/linux.bzImage" maps to ./guest/linux.bzImage or
/// an absolute path). Returns None if the file is absent/unreadable.
#[cfg(target_os = "linux")]
fn read_host_file(path: &[u8]) -> Option<(e::SharedBuffer, usize)> {
    // Fixed stack buffers only — the no_std bump heap is tiny and never freed, and a
    // Vec here (plus read_host_file's size) overflows it and segfaults.
    if path.len() + 1 > 160 { return None; }
    let mut cstr = [0u8; 160];
    cstr[..path.len()].copy_from_slice(path);
    let mut fd = e::linux::host_open(&cstr[..path.len() + 1], false);
    if fd.is_none() && path.first() == Some(&b'/') {
        let rel = &path[1..];
        if rel.len() + 1 <= 160 {
            let mut c2 = [0u8; 160];
            c2[..rel.len()].copy_from_slice(rel);
            fd = e::linux::host_open(&c2[..rel.len() + 1], false);
        }
    }
    let fd = fd?;
    let size = e::linux::host_size(fd) as usize;
    if size == 0 { return None; }
    let mut buf = e::SharedBuffer::create(size)?;
    let _ = e::linux::host_pread(fd, buf.as_mut_slice(), 0);
    Some((buf, size))
}

/// base-linux: whether a guest image is readable from the host filesystem.
#[cfg(target_os = "linux")]
pub fn host_guest_images_present() -> bool {
    for p in [&b"guest/linux.bzImage"[..], b"/guest/linux.bzImage", b"guest/linux.elf", b"guest/netbsd.elf", b"guest/bsd.elf"] {
        let mut c = [0u8; 64];
        if p.len() + 1 > c.len() { continue; }
        c[..p.len()].copy_from_slice(p);
        if e::linux::host_open(&c[..p.len() + 1], false).is_some() { return true; }
    }
    false
}

/// Fetch `/guest/linux.bzImage` from the fs server and stage it into the guest-RAM region
/// (identity: guest phys == region offset), building boot_params/e820/cmdline and recording the
/// virtio-mmio base (region+0x1020) and disk sector count (region+0x1028). Returns the entry RIP
/// (0x100200) the VMM programs, or None if the guest image is unavailable.
pub fn stage_linux_from_vfs(
    region_va: u64,
    virt_mmio_base: u64,
    disk_sectors: u64,
    tsc_khz: u32,
) -> Option<u64> {
    let base = region_va as *mut u8;
    let (buf, len) = read_file(b"/guest/linux.bzImage")?;
    if len < 0x220 {
        return None;
    }
    // Land the raw bzImage at scratch, then copy the protected-mode payload down to 0x100000.
    let scratch = unsafe { base.add(BZ_SCRATCH_GPA as usize) };
    // SAFETY: scratch is inside the guest-RAM region (above the decompression window); buf is the
    // mapped read-only dataspace holding the exact `len` bytes of the bzImage.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_slice().as_ptr(), scratch, len) };
    let setup_sects = unsafe { core::ptr::read_volatile(scratch.add(0x1f1)) } as usize;
    let pm_off = (setup_sects + 1) * 512;
    if pm_off >= len {
        return None;
    }
    let pm_len = len - pm_off;
    // Copy payload scratch[pm_off..len) -> region 0x100000.
    unsafe {
        core::ptr::copy_nonoverlapping(
            scratch.add(pm_off),
            base.add(KERNEL_LOAD_GPA as usize),
            pm_len,
        )
    };

    // boot_params zero page.
    let bp = unsafe { base.add(BOOT_PARAMS_GPA as usize) };
    for i in 0..4096 {
        unsafe { core::ptr::write_volatile(bp.add(i), 0) };
    }
    for i in 0..0x80 {
        let v = unsafe { core::ptr::read_volatile(scratch.add(0x1f1 + i)) };
        unsafe { core::ptr::write_volatile(bp.add(0x1f1 + i), v) };
    }
    // code32_start = where we actually loaded the protected payload.
    unsafe { w32(bp, 0x214, KERNEL_LOAD_GPA as u32) };
    // NOTE: init_size (0x260), heap_end (0x224), alignment (0x230) all come straight from the
    // bzImage header copy above. Do NOT write init_size into 0x224 — 0x224 is heap_end_ptr, and
    // doing so makes the decompressor compute a bogus stack/heap and triple-fault at `mov cr0`.

    // e820: [0,640K) + [1MiB,255MiB) usable.
    unsafe {
        core::ptr::write_volatile(bp.add(0x1e8), 2);
        let e0 = bp.add(0x2d0);
        w64(e0, 0, 0);
        w64(e0, 8, 0x9f000);
        w32(e0, 16, 1);
        let e1 = bp.add(0x2d0 + 20);
        w64(e1, 0, 0x100000);
        w64(e1, 8, 0x1FF00000 - 0x100000);
        w32(e1, 16, 1);
    }

    // cmdline at 0x80000.
    let mut cmd = [0u8; 512];
    let mut cl = 0usize;
    let prefix = b"earlyprintk=serial,ttyS0,115200 console=ttyS0,115200 keep_bootcon nokaslr nopti clocksource=tsc tsc=reliable nmi_watchdog=0 nohz=off ignore_loglevel nr_cpus=1 maxcpus=1 root=/dev/vda rw init=/init tsc_early_khz=";
    for &b in prefix {
        if cl < cmd.len() {
            cmd[cl] = b;
            cl += 1;
        }
    }
    cl += dec(&mut cmd[cl..], tsc_khz);
    // NOTE: no `virtio_mmio.device=` hint here. The ACPI DSDT (installed below) already declares the
    // virtio-mmio block device _HID LNRO0005 at 0xF0000000 / IRQ 11. Passing BOTH the cmdline hint
    // AND the DSDT makes the virtio_mmio driver register the same MMIO region twice -> the second
    // probe fails "-EBUSY: can't request region" and the console/root path misbehaves. The microvm
    // (ehyp-kvm) bzImage path likewise relies on DSDT only. `virt_mmio_base` still drives the RAM
    // header the server reads (region+0x1020) and the device model offset, just not the cmdline.
    if cl < cmd.len() {
        cmd[cl] = 0;
        cl += 1;
    }
    let cptr = unsafe { base.add(CMDLINE_GPA as usize) };
    for i in 0..cl {
        unsafe { core::ptr::write_volatile(cptr.add(i), cmd[i]) };
    }
    unsafe {
        w32(bp, 0x228, CMDLINE_GPA as u32);
        w32(bp, 0x238, cl as u32);
        core::ptr::write_volatile(bp.add(0x211), 0x81);
    }

    // Robustness fallback: mirror the boot_params page to GPA 0 as well. Some VM-entry paths hand the
    // decompressor RSI=0 instead of the set boot_params pointer (first-launch guest_esi vs resume
    // guest_rsi); with a zero page at 0 the header reads ([rsi+0x230]/[rsi+0x260]) then still resolve.
    for i in 0..4096usize {
        let v = unsafe { core::ptr::read_volatile(bp.add(i)) };
        unsafe { core::ptr::write_volatile((base as *mut u8).add(i), v) };
    }
    // Install ACPI (RSDP@0xE0000 + XSDT/FADT/MADT/DSDT@0xE1000). The DSDT declares the virtio-mmio
    // block device _HID LNRO0005 at 0xF0000000 with ExtendedInterrupt IRQ 11 -- this is the ONLY way
    // the Linux virtio_mmio driver learns the transport (matches the working ehyp-kvm acpi=true
    // config; the old MP-table path left Linux with no ACPI DSDT, so virtio-mmio never attached and
    // root=/dev/vda was never found). Also publish the RSDP pointer in boot_params (0x70) so the
    // kernel finds ACPI early without a full BIOS scan.
    let rsdp = install_acpi(base, 1);
    unsafe {
        // boot_params.acpi_rsdp_addr is at offset 0x70 (u64).
        core::ptr::write_volatile(bp.add(0x70) as *mut u32, rsdp as u32);
        core::ptr::write_volatile(bp.add(0x74) as *mut u32, (rsdp >> 32) as u32);
    }
    // Record device wiring + entry header the server reads.
    unsafe {
        w64(base, 0x1020, virt_mmio_base);
        w64(base, 0x1028, disk_sectors);
        // elf_entry=0 -> main takes the Linux bzImage branch (setup_vmcs_linux, 64-bit long mode,
        // matching the working KVM baseline). A nonzero 0x1000 would select the generic PVH/ELF
        // 32-bit entry, which is wrong for a bzImage.
        w64(base, 0x1000, 0);
        core::ptr::write_volatile(base.add(0x1008), 0);
    }
    // Keep the dataspace alive until we've copied everything out (it is; buf drops at fn end).
    Some(KERNEL_LOAD_GPA + 0x200)
}

/// Fetch `/guest/rootfs.img` into a VMM-owned `SharedBuffer` and return it (buffer, len). The disk
/// backing does NOT live in the init-granted `disk-region` (fixed at 64 MiB in init); the VMM owns the
/// buffer, so the guest disk can be as large as guest RAM / a scatter region allows. virtio-blk only
/// needs a contiguous VA + length, which the SharedBuffer provides.
pub fn load_disk_from_vfs() -> Option<(e::SharedBuffer, usize)> {
    read_file(b"/guest/rootfs.img")
}

fn dec(buf: &mut [u8], mut v: u32) -> usize {
    let mut d = [0u8; 10];
    let mut n = 0usize;
    if v == 0 {
        d[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            d[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    let mut i = 0usize;
    while n > 0 {
        n -= 1;
        if i < buf.len() {
            buf[i] = d[n];
            i += 1;
        }
    }
    i
}

// ---- Legacy Intel MP table (for non-ACPI Linux) -------------------------------------------------
// easyos provides no ACPI MADT, so Linux reports "ACPI MADT or MP tables are not detected" and falls
// back to virtual-wire with NO interrupt controller, leaving the virtio-mmio IRQ unroutable (disk is
// detected but completion IRQs never reach a handler -> mount stalls). An MP table (floating pointer
// @0xF0000 -> config @0xF1000) declaring the LAPIC and an IOAPIC @0xFEC00000 lets Linux set up IOAPIC
// routing for the virtio IRQ, exactly as qemu does.
const MP_FP_ADDR: usize = 0xF_0000;
const MP_CFG_ADDR: usize = 0xF_1000;

fn mp_checksum(b: &[u8]) -> u8 {
    let mut s: u8 = 0;
    for &x in b { s = s.wrapping_add(x); }
    0u8.wrapping_sub(s)
}

/// Write a minimal MPS 1.4 table: `ncpus` processors, 1 IOAPIC @0xFEC00000, ISA IRQ 0..=15 routed to
/// IOAPIC pins 0..=15, LINT0=ExtINT / LINT1=NMI. Writes into guest RAM at `base` (region VA).
pub fn install_mptable(base: *mut u8, ncpus: u8) -> bool { install_mptable_n(base, ncpus, 0) }
pub fn install_mptable_n(base: *mut u8, ncpus: u8, virtio_gsi_base: u32) -> bool {
    let mut body = [0u8; 512];
    let mut n = 0usize;
    let ioapicid = ncpus.wrapping_add(1);
    // Processor entries (20 bytes each)
    for cpu in 0..ncpus {
        let mut e = [0u8; 20];
        e[0] = 0; // MP_PROCESSOR
        e[1] = cpu; // APIC ID
        e[2] = 0x14; // APIC version
        e[3] = 0x01 | if cpu == 0 { 0x02 } else { 0 }; // ENABLED | BOOT
        e[4..8].copy_from_slice(&0x600u32.to_le_bytes()); // cpufeature (family/model)
        e[8..12].copy_from_slice(&0x201u32.to_le_bytes()); // featureflag: APIC|FPU
        body[n..n+20].copy_from_slice(&e); n += 20;
    }
    // Bus entry (8 bytes): ISA
    { let mut e=[0u8;8]; e[0]=1; e[1]=0; e[2..8].copy_from_slice(b"ISA   "); body[n..n+8].copy_from_slice(&e); n+=8; }
    // IOAPIC entry (8 bytes)
    { let mut e=[0u8;8]; e[0]=2; e[1]=ioapicid; e[2]=0x14; e[3]=1; e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes()); body[n..n+8].copy_from_slice(&e); n+=8; }
    // Intsrc entries IRQ0..=15 -> IOAPIC pins (8 bytes each)
    for i in 0u8..=15 {
        let mut e=[0u8;8];
        e[0]=3; e[1]=0; // MP_INTSRC, MP_INT
        e[2..4].copy_from_slice(&0u16.to_le_bytes()); // irqflag default
        e[4]=0; // src bus id
        e[5]=i; // src bus irq
        e[6]=ioapicid; // dest apic
        // Standard x86 ISA->IOAPIC pin mapping (qemu/mptable): IRQ0 and IRQ2 are swapped because the
        // 8259 cascade uses IRQ2. IRQ0 (PIT timer) -> GSI2, IRQ2 -> GSI0. Getting this identity routed
        // the timer to GSI0 which the guest's attimer/clock init rejects -> no timer attached.
        e[7]= if i==0 {2} else if i==2 {0} else {i};
        body[n..n+8].copy_from_slice(&e); n+=8;
    }
    // Second IOAPIC (qemu microvm: ioapic2@0xFED00000, GSI base 24). NetBSD's virtio_mmio rejects
    // ISA IRQ 5..10 and needs GSI >= 24; declaring ioapic2 lets it route the virtio IRQ there.
    let have_ioapic2 = virtio_gsi_base >= 24;
    let ioapic2id = ioapicid.wrapping_add(1);
    if have_ioapic2 {
        { let mut e=[0u8;8]; e[0]=2; e[1]=ioapic2id; e[2]=0x14; e[3]=1; e[4..8].copy_from_slice(&0xFED0_0000u32.to_le_bytes()); body[n..n+8].copy_from_slice(&e); n+=8; }
        // Route virtio ISA IRQ (24..26) -> ioapic2 pins 0..2 (GSI 24..26), level/active-high (0b1101).
        for k in 0u8..3 {
            let mut e=[0u8;8]; e[0]=3; e[1]=0; e[2]=0b1101; e[3]=0;
            e[4]=0; e[5]=virtio_gsi_base as u8 + k; e[6]=ioapic2id; e[7]=k;
            body[n..n+8].copy_from_slice(&e); n+=8;
        }
    }
    // LINT0 = ExtINT, LINT1 = NMI (8 bytes each)
    { let mut e=[0u8;8]; e[0]=4; e[1]=3; e[4]=0; e[5]=0; e[6]=0; e[7]=0; body[n..n+8].copy_from_slice(&e); n+=8; }
    { let mut e=[0u8;8]; e[0]=4; e[1]=1; e[4]=0; e[5]=0; e[6]=0xFF; e[7]=1; body[n..n+8].copy_from_slice(&e); n+=8; }

    // Config header (44 bytes) + body
    let total = 44 + n;
    let mut cfg = [0u8; 44 + 512];
    cfg[0..4].copy_from_slice(b"PCMP");
    cfg[4..6].copy_from_slice(&(total as u16).to_le_bytes());
    cfg[6] = 4; // spec
    // checksum at [7]
    cfg[8..16].copy_from_slice(b"EASYOS  ");
    cfg[16..28].copy_from_slice(b"000000000000");
    // oemptr(28..32)=0, oemsize(32..34)=0
    let entry_count = ncpus as u16 + 1 + 1 + 16 + 2 + if have_ioapic2 {1+3} else {0}; // +ioapic2,intsrc24-26
    cfg[34..36].copy_from_slice(&entry_count.to_le_bytes());
    cfg[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes()); // LAPIC base
    cfg[44..44+n].copy_from_slice(&body[..n]);
    cfg[7] = mp_checksum(&cfg[..total]);

    // Floating pointer (16 bytes)
    let mut fp = [0u8; 16];
    fp[0..4].copy_from_slice(b"_MP_");
    fp[4..8].copy_from_slice(&(MP_CFG_ADDR as u32).to_le_bytes());
    fp[8] = 1; // length in 16-byte units
    fp[9] = 4; // spec
    fp[10] = mp_checksum(&fp[..16]);

    // Write into guest RAM (identity: region VA + GPA).
    unsafe {
        for i in 0..total { core::ptr::write_volatile(base.add(MP_CFG_ADDR + i), cfg[i]); }
        for i in 0..16 { core::ptr::write_volatile(base.add(MP_FP_ADDR + i), fp[i]); }
    }
    true
}

// ---- PVH ELF guest staging (FreeBSD / NetBSD) ----------------------------------------------------
// Route-B equivalent of the kernel's PVH staging: read the ELF kernel from the VFS, load each PT_LOAD
// at its p_paddr, write an hvm_start_info + memory map below 1 MiB, and record the entry / start_info /
// pvh flag in the region header the server reads (0x1000/0x1008/0x1010/0x1030).
const PVH_START_INFO: u64 = 0x6000;
const PVH_MEMMAP: u64 = 0x7000;
const PVH_MAGIC: u32 = 0x336e_c578;

fn rd32_at(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3]]) }
fn rd16_at(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o],b[o+1]]) }
fn rd64_at2(b: &[u8], o: usize) -> u64 {
    let mut x=0u64; for i in 0..8 { x |= (b[o+i] as u64) << (i*8); } x
}

/// Stage a PVH ELF kernel (`kpath`) into the guest region at `region_va`; `netbsd` sets the
/// region+0x1030 flag that keeps the IOAPIC trapped. Returns the 32-bit PVH entry, or None.
pub fn stage_pvh_from_vfs(kpath: &[u8], region_va: u64, mode: u8) -> Option<u64> {
    let netbsd = mode == 1;
    let linux = mode == 2;
    let (buf, len) = read_file(kpath)?;
    let img = buf.as_slice();
    if len < 64 || &img[0..4] != b"\x7fELF" { return None; }
    let is64 = img[4] == 2;
    if !is64 { return None; } // 64-bit ELF only here (FreeBSD/NetBSD amd64)
    let base = region_va as *mut u8;
    // Interrupt-controller + device description:
    //  * FreeBSD microvm kernel uses ACPI (MADT for LAPIC/IOAPIC + DSDT declaring the virtio-mmio
    //    device _HID LNRO0005, which is the ONLY way it learns the blk transport at 0xF0000000).
    //  * NetBSD microvm kernel has ACPI disabled and needs the legacy MP table.
    let rsdp = if netbsd { install_mptable_n(base, 1, 24); 0 } else { install_acpi(base, 1) };
    // Program headers
    let phoff = rd64_at2(img, 0x20) as usize;
    let phentsize = rd16_at(img, 0x36) as usize;
    let phnum = rd16_at(img, 0x38) as usize;
    let mut entry = rd64_at2(img, 0x18); // fallback: ELF e_entry
    // PVH requires the 32-bit PHYS32 entry from the Xen note (type 0x12), NOT e_entry. Par[se the
    // .note.Xen PT_NOTE / section notes for XEN_ELFNOTE_PHYS32_ENTRY and use it.
    { let shoff = rd64_at2(img, 0x28) as usize; let shentsize = rd16_at(img, 0x3a) as usize; let shnum = rd16_at(img, 0x3c) as usize;
      for i in 0..shnum {
        let sh = shoff + i*shentsize; if sh+64>len { break; }
        let sh_off = rd64_at2(img, sh+24) as usize; let sh_size = rd64_at2(img, sh+32) as usize;
        if sh_off+sh_size>len { continue; }
        let mut p = sh_off;
        while p+12 <= sh_off+sh_size {
            let namesz = rd32_at(img,p) as usize; let descsz = rd32_at(img,p+4) as usize; let ntype = rd32_at(img,p+8);
            let name = &img[p+12..(p+12+namesz).min(len)];
            let desc_off = p+12+((namesz+3)&!3);
            if name.starts_with(b"Xen") && ntype==0x12 && descsz>=4 && desc_off+4<=len {
                entry = rd32_at(img, desc_off) as u64;
            }
            p = desc_off + ((descsz+3)&!3);
        }
      }
    }
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if ph + 56 > len { return None; }
        let p_type = rd32_at(img, ph);
        if p_type != 1 { continue; } // PT_LOAD
        let p_offset = rd64_at2(img, ph + 8) as usize;
        let p_paddr  = rd64_at2(img, ph + 24);
        let p_filesz = rd64_at2(img, ph + 32) as usize;
        let p_memsz  = rd64_at2(img, ph + 40) as usize;
        if p_filesz > 0 {
            if p_offset + p_filesz > len { return None; }
            // SAFETY: p_paddr is a guest-physical address inside the 256 MiB region; copy from img.
            unsafe {
                for k in 0..p_filesz {
                    core::ptr::write_volatile(base.add(p_paddr as usize + k), img[p_offset + k]);
                }
                // zero the bss tail
                for k in p_filesz..p_memsz {
                    core::ptr::write_volatile(base.add(p_paddr as usize + k), 0);
                }
            }
        }
    }
    // hvm_start_info @0x6000 (56 bytes): magic, version, flags, nr_modules, modlist, cmdline, rsdp,
    // memmap_paddr, memmap_entries.
    let w32 = |off: u64, v: u32| unsafe { core::ptr::write_volatile(base.add(off as usize) as *mut u32, v) };
    let w64 = |off: u64, v: u64| unsafe { core::ptr::write_volatile(base.add(off as usize) as *mut u64, v) };
    w32(PVH_START_INFO + 0, PVH_MAGIC);
    w32(PVH_START_INFO + 4, 1); // version
    w32(PVH_START_INFO + 8, 0); // flags
    w32(PVH_START_INFO + 12, 0); // nr_modules
    w64(PVH_START_INFO + 16, 0); // modlist_paddr
    // PVH cmdline (NetBSD/FreeBSD read it): force serial console and single-user-ish boot.
    let mut cmd = [0u8; 160];
    // FreeBSD: also tell it the root device so it doesn't drop to the mountroot prompt. The
    // virtio-blk disk shows up as da0; its UFS root partition is da0s1a (ffs).
    // NetBSD: its own MICROVM config documents `-append "root=ld0a console=com rw -z"`. Use console=com
    // (not com0) and give the root disk so it does not prompt.
    // NetBSD's pvbus parses 'virtio_mmio.device=<size>@<addr>:<irq>' kernel parameters to find the
    // virtio-mmio transports (no ACPI/PCI in the microvm config). Without it NetBSD never probes the
    // blk device and loops on a missing root. Base 0xF0000000 matches the staged virtio-mmio.
    let cs: &[u8] = if linux {
        b"console=ttyS0 root=/dev/vda rw init=/init"
    } else if netbsd {
        // NetBSD's virtio_mmio intr_establish REJECTS legacy ISA IRQs 5..10; it accepts GSI >= 24
        // (2nd IOAPIC). ehyp-kvm MEASURED exactly this. So place virtio-mmio at 0xFEB00000 with IRQ 24.
        b"root=ld0a console=com rw -z virtio_mmio.device=512@0xFEB00000:24"
    } else { b"console=comconsole vfs.root.mountfrom=ufs:/dev/vtbd0" };
    cmd[..cs.len()].copy_from_slice(cs);
    let cmd_gpa = 0x8_0000u64;
    unsafe { for i in 0..cmd.len() { core::ptr::write_volatile(base.add(cmd_gpa as usize + i), cmd[i]); } }
    w64(PVH_START_INFO + 24, cmd_gpa); // cmdline_paddr
    w64(PVH_START_INFO + 32, rsdp); // rsdp_paddr (ACPI RSDP for FreeBSD; 0 for NetBSD MP path)
    w64(PVH_START_INFO + 40, PVH_MEMMAP); // memmap_paddr
    w32(PVH_START_INFO + 48, 2); // memmap_entries
    // memmap: [0,640K) RAM, [1M, 255M) RAM  (24 bytes each)
    let me = |e: u64, addr: u64, size: u64, ty: u32| unsafe {
        let p = base.add((PVH_MEMMAP + e*24) as usize);
        core::ptr::write_volatile(p as *mut u64, addr);
        core::ptr::write_volatile(p.add(8) as *mut u64, size);
        core::ptr::write_volatile(p.add(16) as *mut u32, ty);
        core::ptr::write_volatile(p.add(20) as *mut u32, 0);
    };
    me(0, 0, 0x9_FC00, 1);
    // Usable RAM ends at 254 MiB (0x0FE0_0000), NOT 255 MiB: the EPT page tables and the
    // LAPIC/IOAPIC scratch backing pages live in the top of the 256 MiB region at 0x0FE0_0000..
    // (mmio_pd=0x0FE00000, LAPIC_SCRATCH=0x0FE03000, IOAPIC_SCRATCH=0x0FE05000, PML4_OFF=0x0FF00000).
    // Advertising them as usable let the guest allocate/overwrite them -> EPT/LAPIC corruption ->
    // LAPIC ICR (0xFEE00300) traps wrongly -> FreeBSD page fault in kthread_add. qemu's memory map
    // also stops short of its control structures.
    me(1, 0x10_0000, 0x0FE0_0000 - 0x10_0000, 1);
    // Region header the server reads.
    w64(0x1000, entry & 0xffff_ffff); // 32-bit PVH entry
    unsafe { core::ptr::write_volatile(base.add(0x1008), 1u8); } // pvh_mode = 1
    w64(0x1010, PVH_START_INFO); // RBX = start_info
    w64(0x1030, if netbsd { 1 } else { 0 }); // netbsd flag
    // Virtio-mmio base the server's device model must match. NetBSD uses 0xFEB00000 (GSI24/ioapic2).
    w64(0x1020, if netbsd { 0xFEB0_0000 } else { 0 });
    Some(entry & 0xffff_ffff)
}

// ---- ACPI tables for FreeBSD (generated by the shared crate acpi::build; verbatim) -----------------
// Includes MADT (1 xAPIC CPU + IOAPIC + IRQ0 override) and a DSDT declaring the virtio-mmio device at
// 0xF0000000 (_HID LNRO0005, GSI 11) so FreeBSD's virtio_mmio driver attaches the blk transport. This
// is the same table set the KVM path uses to boot FreeBSD.
const ACPI_RSDP_GPA: usize = 0xE_0000;
const ACPI_TABLES_GPA: usize = 0xE_1000;
const ACPI_RSDP_BYTES: [u8; 36] = [82,83,68,32,80,84,82,32,27,69,65,83,89,69,77,2,0,0,0,0,36,0,0,0,0,16,14,0,0,0,0,0,190,0,0,0];
const ACPI_TABLES_BYTES: [u8; 750] = [88,83,68,84,52,0,0,0,1,93,69,65,83,89,69,77,69,65,83,89,69,77,88,83,1,0,0,0,82,86,65,84,0,0,0,1,52,16,14,0,0,0,0,0,72,17,14,0,0,0,0,0,70,65,67,80,20,1,0,0,3,55,69,65,83,89,69,77,69,65,83,89,69,77,70,84,1,0,0,0,82,86,65,84,0,0,0,1,174,18,14,0,146,17,14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,6,0,0,0,0,0,0,4,6,0,0,0,0,0,0,0,0,0,0,8,6,0,0,4,0,2,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,174,18,14,0,0,0,0,0,146,17,14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,65,80,73,67,74,0,0,0,3,137,69,65,83,89,69,77,69,65,83,89,69,77,65,68,1,0,0,0,82,86,65,84,0,0,0,1,0,0,224,254,1,0,0,0,0,8,0,0,1,0,0,0,1,12,0,0,0,0,192,254,0,0,0,0,2,10,0,0,2,0,0,0,0,0,68,83,68,84,28,1,0,0,1,248,69,65,83,89,69,77,69,65,83,89,69,77,68,83,1,0,0,0,82,86,65,84,0,0,0,1,16,71,14,92,95,83,66,95,91,130,72,4,86,48,48,48,8,95,72,73,68,13,76,78,82,79,48,48,48,53,0,8,95,85,73,68,0,8,95,67,67,65,1,8,95,83,84,65,10,15,8,95,67,82,83,17,26,10,23,134,9,0,1,0,0,0,240,0,2,0,0,137,6,0,3,1,11,0,0,0,121,0,91,130,55,67,79,77,49,8,95,72,73,68,13,80,78,80,48,53,48,49,0,8,95,83,84,65,10,15,8,95,85,73,68,10,1,8,95,67,82,83,17,16,10,13,71,1,248,3,248,3,1,8,34,16,0,121,0,91,130,32,80,87,82,66,8,95,72,73,68,13,80,78,80,48,67,48,67,0,8,95,85,73,68,0,8,95,83,84,65,10,15,91,130,57,71,69,68,95,8,95,72,73,68,13,65,67,80,73,48,48,49,51,0,8,95,85,73,68,13,71,69,68,0,8,95,67,82,83,17,14,10,11,137,6,0,1,1,9,0,0,0,121,0,20,6,95,69,86,84,9,16,15,92,0,8,95,83,53,95,18,6,4,0,0,0,0,70,65,67,83,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];

/// Write the known-good ACPI set (RSDP@0xE0000; XSDT+FADT+MADT+DSDT@0xE1000) into guest RAM; the DSDT
/// describes the virtio-mmio blk device. Returns the RSDP physical address.
pub fn install_acpi(base: *mut u8, _ncpus: u8) -> u64 {
    unsafe {
        for i in 0..ACPI_RSDP_BYTES.len() { core::ptr::write_volatile(base.add(ACPI_RSDP_GPA+i), ACPI_RSDP_BYTES[i]); }
        for i in 0..ACPI_TABLES_BYTES.len() { core::ptr::write_volatile(base.add(ACPI_TABLES_GPA+i), ACPI_TABLES_BYTES[i]); }
    }
    ACPI_RSDP_GPA as u64
}
