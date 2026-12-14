//! VFS->region loader + Linux staging used by the easyemu VMM server on easyos.
//!
//! Route-B self-loading: the VMM server fetches its guest (bzImage + disk) from the squashfs rootfs
//! via the fs server (ep50/51). It uses the DATASPACE protocol (`fs_read_all`): one PATH_OPEN to
//! learn the size, then one READ_INTO that hands the fs server a SharedBuffer to decode the whole
//! file into. This avoids the legacy chunk protocol entirely — the chunk READ_CHUNK copy target
//! (P_DATA=512) overlaps the control area (P_PATH=1024), so doing it in the same control page
//! clobbers the path/token mid-read. `fs_read_all` writes into a *separate* buffer, so the control
//! page is never touched by file data.

use libeasyrt as e;

const FS_REQ: u64 = 50;
const FS_REP: u64 = 51;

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

/// Fetch `path` from the fs server as one dataspace read. Returns the mapped buffer (the caller
/// keeps it alive for as long as the copied data is needed) and its length.
fn read_file(path: &[u8]) -> Option<(e::SharedBuffer, usize)> {
    let mut ctl = e::SharedPage::map(e::find_cap_nth(e::CAP_SHAREDPAGE, 0)?, 4096)?;
    // PATH_OPEN + READ_INTO are single-client on the fs channel; init is idle in its reconcile loop
    // by the time the VMM runs. Retry a few times in case init is still finishing its last fs access.
    for _ in 0..64 {
        if let Some(r) = e::fs_read_all(FS_REQ, FS_REP, &mut ctl, path) {
            return Some(r);
        }
        e::yield_now();
    }
    None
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
    e::log(0xC820 | (((len as u64) & 0xffff) << 16));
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
        w64(e1, 8, 0x0FF00000 - 0x100000);
        w32(e1, 16, 1);
    }

    // cmdline at 0x80000.
    let mut cmd = [0u8; 512];
    let mut cl = 0usize;
    let prefix = b"earlyprintk=serial,ttyS0,115200 console=ttyS0,115200 keep_bootcon nokaslr nopti clocksource=tsc tsc=reliable idle=poll nmi_watchdog=0 nohz=off ignore_loglevel nr_cpus=1 maxcpus=1 root=/dev/vda rw init=/init tsc_early_khz=";
    for &b in prefix {
        if cl < cmd.len() {
            cmd[cl] = b;
            cl += 1;
        }
    }
    cl += dec(&mut cmd[cl..], tsc_khz);
    // virtio-mmio device hint: the block device sits at exactly `virt_mmio_base` (service_mmio treats
    // offset 0 as the block transport). Format: virtio_mmio.device=<size>@<base>:<irq>.
    {
        let sep = b" virtio_mmio.device=512@0x";
        for &b in sep {
            if cl < cmd.len() { cmd[cl] = b; cl += 1; }
        }
        // hex-print virt_mmio_base (no leading zeros)
        let mut hx = [0u8; 16];
        let mut n = 0usize;
        let mut v = virt_mmio_base;
        if v == 0 { hx[0] = b'0'; n = 1; }
        else {
            while v > 0 { let d = (v & 0xf) as u8; hx[n] = if d < 10 { b'0' + d } else { b'a' + d - 10 }; n += 1; v >>= 4; }
        }
        while n > 0 { n -= 1; if cl < cmd.len() { cmd[cl] = hx[n]; cl += 1; } }
        let tail = b":11";
        for &b in tail { if cl < cmd.len() { cmd[cl] = b; cl += 1; } }
    }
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
    // Install a legacy MP table so Linux discovers the IOAPIC (no ACPI MADT here); otherwise it
    // falls to virtual-wire with no controller and the virtio IRQ never routes -> mount stalls.
    install_mptable(base, 1);
    // Record device wiring + entry header the server reads.
    unsafe {
        w64(base, 0x1020, virt_mmio_base);
        w64(base, 0x1028, disk_sectors);
        w64(base, 0x1000, KERNEL_LOAD_GPA + 0x200);
        core::ptr::write_volatile(base.add(0x1008), 0);
    }
    // Keep the dataspace alive until we've copied everything out (it is; buf drops at fn end).
    Some(KERNEL_LOAD_GPA + 0x200)
}

/// Load `/guest/rootfs.img` into the guest disk region at `disk_region_va`. Returns the byte
/// length loaded (for the sector count), or None.
pub fn load_disk_from_vfs(disk_region_va: u64, max_len: usize) -> Option<usize> {
    if disk_region_va == 0 {
        return None;
    }
    let (buf, len) = read_file(b"/guest/rootfs.img")?;
    e::log(0xC821 | (((len as u64) & 0xffff) << 16));
    if len > max_len {
        return None;
    }
    let dst = disk_region_va as *mut u8;
    // SAFETY: dst is the mapped disk region (>= len bytes per max_len check); buf holds `len` bytes.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_slice().as_ptr(), dst, len) };
    Some(len)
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
pub fn install_mptable(base: *mut u8, ncpus: u8) -> bool {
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
        e[7]=i; // dest pin
        body[n..n+8].copy_from_slice(&e); n+=8;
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
    let entry_count = ncpus as u16 + 1 + 1 + 16 + 2; // cpu + bus + ioapic + intsrc16 + lint2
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
