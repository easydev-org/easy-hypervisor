//! Disk backing-file helpers (extracted from lib.rs): open a raw/qcow2 disk, and the sparse
//! reflink-or-copy overlay that avoids a 128 GiB dense copy when FICLONE is unavailable.


/// Open a disk for read+write. When `overlay` is true, the guest must NOT mutate the source image, so
/// we make a per-boot copy-on-write copy in `work_dir` and open that. We try a reflink (FICLONE) first
/// (cheap, copy-on-write at the filesystem level) and fall back to a plain copy. MEASURED: the pc path
/// previously opened the source read+write directly, so repeated boots dirtied/shrunk the base image.
pub(crate) fn open_disk_file(
    path: &str,
    overlay: bool,
    work_dir: &str,
) -> std::io::Result<std::fs::File> {
    if !overlay {
        return std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path);
    }
    let base = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk.img".into());
    let ov = std::path::Path::new(work_dir).join(format!("{base}.overlay"));
    std::fs::create_dir_all(work_dir)?;
    // (Re)create the overlay each boot so it starts from the pristine source.
    let _ = std::fs::remove_file(&ov);
    let src = std::fs::File::open(path)?;
    let dst = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&ov)?;

    // 1. REFLINK (best): an O(1) copy-on-write clone on btrfs/XFS(reflink). Costs no data copy.
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        const FICLONE: libc::c_ulong = 0x4004_9409;
        // SAFETY: both fds are valid open files owned by the caller; FICLONE takes no user pointer; result is checked.
        let r = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
        drop(src);
        drop(dst);
        if r == 0 {
            return std::fs::OpenOptions::new().read(true).write(true).open(&ov);
        }
    }
    #[cfg(not(unix))]
    {
        drop(src);
        drop(dst);
    }

    // 2. SPARSE copy (fallback): copy only the DATA runs, leaving holes as holes. This is what
    //    `cp --sparse=always` does and is REQUIRED for large sparse images: a plain `std::io::copy`
    //    would turn a 128 GiB-apparent / 33 MiB-allocated disk into a dense 128 GiB file, hanging the
    //    VMM and filling the host. If SEEK_DATA/SEEK_HOLE are unsupported here, we FAIL LOUDLY rather
    //    than fall back to a dense copy — data safety over convenience.
    sparse_copy(std::path::Path::new(path), &ov).map_err(|e| {
        std::io::Error::new(e.kind(), format!(
            "overlay of {path}: reflink unsupported and sparse copy failed ({e}); refusing to do a \
             dense copy of a possibly-sparse disk. Use overlay=false, or a reflink filesystem (btrfs/XFS), \
             or copy the disk yourself with `cp --sparse=always`."))
    })?;
    std::fs::OpenOptions::new().read(true).write(true).open(&ov)
}

/// Copy `src` to `dst` preserving holes using SEEK_DATA/SEEK_HOLE. Writes only real data segments and
/// then `ftruncate`s to the source length so the trailing hole is preserved. Returns an error
/// (EOPNOTSUPP) if the kernel/filesystem does not support hole seeking — the caller turns that into a
/// loud failure instead of silently densifying the image.
#[cfg(unix)]
pub(crate) fn sparse_copy(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let s = std::fs::File::open(src)?;
    let size = s.metadata()?.len();
    let d = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)?;
    let sfd = s.as_raw_fd();
    let dfd = d.as_raw_fd();
    let mut off: i64 = 0;
    let end = size as i64;
    // 1 MiB chunks keep memory bounded while still doing few syscalls on real data.
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK];
    while off < end {
        // SAFETY: lseek on a valid fd with SEEK_DATA/SEEK_HOLE; returns the next boundary or -1 on
        // error (ENXIO = no more data; EINVAL/EOPNOTSUPP = unsupported, treated as an error here).
        let data = unsafe { libc::lseek(sfd, off, libc::SEEK_DATA) };
        if data < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break;
            } // no more data: rest is hole
            return Err(e);
        }
        if data >= end {
            break;
        }
        // SAFETY: same as above; SEEK_HOLE finds the end of this data run.
        let hole = unsafe { libc::lseek(sfd, data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let run_end = hole.min(end);
        let mut pos = data;
        while pos < run_end {
            let want = ((run_end - pos) as usize).min(CHUNK);
            // SAFETY: pread/pwrite with valid fds and a buffer of `want` <= buf.len() bytes.
            let n = unsafe { libc::pread(sfd, buf.as_mut_ptr() as *mut _, want, pos) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if n == 0 {
                break;
            }
            let mut written = 0i64;
            while written < n as i64 {
                // SAFETY: pwrite with a valid dst fd and a source pointer+len that stay inside `buf`
                // (offset `written` in [0, n), length n-written), at a valid file offset.
                let w = unsafe {
                    libc::pwrite(
                        dfd,
                        buf.as_ptr().add(written as usize) as *const _,
                        (n as i64 - written) as usize,
                        pos + written,
                    )
                };
                if w < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                written += w as i64;
            }
            pos += n as i64;
        }
        off = run_end;
    }
    // Preserve the trailing hole / exact length.
    // SAFETY: ftruncate on a valid fd to the source length.
    if unsafe { libc::ftruncate(dfd, end) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    d.sync_all()?;
    Ok(())
}

/// Windows sparse copy: query the allocated ranges of the source with FSCTL_QUERY_ALLOCATED_RANGES
/// and copy only those runs into a FILE_FLAG_SPARSE destination, then set the final size so holes
/// remain holes (equivalent to `cp --sparse=always`). Fails loudly if the FS cannot report ranges,
/// never silently turns a huge sparse image into a dense one.
#[cfg(windows)]
pub(crate) fn sparse_copy(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FILE_FLAG_SPARSE_FILE: u32 = 0x0000_0040;
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileAllocatedRangeBuffer {
        file_offset: i64,
        length: i64,
    }
    let s = std::fs::File::open(src)?;
    let size = s.metadata()?.len();
    let d = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_SPARSE_FILE)
        .open(dst)?;
    let sh = s.as_raw_handle() as HANDLE;
    let dh = d.as_raw_handle() as HANDLE;
    let mut bytes = 0u32;
    // Mark the destination sparse so writing past holes allocates only the written clusters.
    let ok = unsafe {
        DeviceIoControl(dh, FSCTL_SET_SPARSE, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut bytes, std::ptr::null_mut())
    };
    if ok == 0 {
        // Some filesystems don't support sparse files; still copy data runs correctly below.
    }
    let mut pos: i64 = 0;
    let end = size as i64;
    let mut buf = vec![0u8; 1 << 20];
    while pos < end {
        let inbuf = FileAllocatedRangeBuffer { file_offset: pos, length: end - pos };
        let mut outbuf = [FileAllocatedRangeBuffer { file_offset: 0, length: 0 }; 64];
        let ok = unsafe {
            DeviceIoControl(
                sh,
                FSCTL_QUERY_ALLOCATED_RANGES,
                &inbuf as *const _ as *const _,
                std::mem::size_of::<FileAllocatedRangeBuffer>() as u32,
                outbuf.as_mut_ptr() as *mut _,
                std::mem::size_of_val(&outbuf) as u32,
                &mut bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            // ERROR_MORE_DATA (234) still fills the buffer; otherwise the FS cannot report ranges.
            if e.raw_os_error() != Some(234) {
                return Err(e);
            }
        }
        let n = bytes as usize / std::mem::size_of::<FileAllocatedRangeBuffer>();
        if n == 0 {
            break;
        }
        for r in &outbuf[..n] {
            let mut off = r.file_offset;
            let mut left = r.length;
            while left > 0 {
                let want = (left as usize).min(buf.len());
                crate::sys::read_exact_at(&s, &mut buf[..want], off as u64)?;
                crate::sys::write_all_at(&d, &buf[..want], off as u64)?;
                off += want as i64;
                left -= want as i64;
            }
            pos = (r.file_offset + r.length).max(pos);
        }
        if n < outbuf.len() {
            break;
        }
    }
    d.set_len(size)?;
    Ok(())
}

/// Open a disk as a `Disk` backend: qcow2 by magic (needs no overlay copy — its own COW is the
/// overlay), otherwise a raw file (optionally reflinked/sparse-copied for `overlay`).
pub(crate) fn open_disk(
    path: &str,
    overlay: bool,
    work_dir: &str,
) -> std::io::Result<Box<dyn crate::disk::Disk>> {
    // Sniff the first 4 bytes: qcow2 starts with "QFI\xfb" (0x51 0x46 0x49 0xfb).
    let mut magic = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open(path) {
        use std::io::Read;
        let _ = f.read_exact(&mut magic);
    }
    if magic == [0x51, 0x46, 0x49, 0xfb] {
        // With overlay=true the guest MUST NOT mutate the published base image (OVMF/the OS write the
        // ESP, boot blocks, fs journal). A qcow2 base is not a safe write target for many boots, so copy
        // it (reflink/sparse) into work_dir first -- exactly what open_disk_file does for raw.
        if overlay {
            let base = std::path::Path::new(path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "disk.qcow2".into());
            let ov = std::path::Path::new(work_dir).join(format!("{base}.overlay.qcow2"));
            std::fs::create_dir_all(work_dir)?;
            let _ = std::fs::remove_file(&ov);
            // Reflink (O(1) COW) if supported, else a byte-for-byte copy. A qcow2 is small (the
            // container, not the 128 GiB virtual size), so a plain copy is acceptable as a fallback.
            #[cfg(unix)]
            {
                let src = std::fs::File::open(path)?;
                let dst = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&ov)?;
                use std::os::unix::io::AsRawFd;
                const FICLONE: libc::c_ulong = 0x4004_9409;
                // SAFETY: both fds are valid open files; FICLONE takes no user pointer; result is checked.
                let r = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
                drop(src); drop(dst);
                if r != 0 {
                    std::fs::copy(path, &ov)?;
                }
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(path, &ov)?;
            }
            tracing::info!(path = %path, overlay = %ov.display(), "qcow2 disk copied to overlay");
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&ov)?;
            return Ok(Box::new(crate::disk::Qcow2Disk::open(f)?));
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        return Ok(Box::new(crate::disk::Qcow2Disk::open(f)?));
    }
    let f = open_disk_file(path, overlay, work_dir)?;
    Ok(Box::new(crate::disk::RawDisk::new(f)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_copy_preserves_holes() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = std::env::temp_dir().join(format!("ee-sparse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");
        // 8 MiB apparent, data only in two 4 KiB islands -> tiny allocated size.
        {
            let mut f = std::fs::File::create(&src).unwrap();
            f.set_len(8 << 20).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&[0xAA; 4096]).unwrap();
            f.seek(SeekFrom::Start(4 << 20)).unwrap();
            f.write_all(&[0xBB; 4096]).unwrap();
            f.sync_all().unwrap();
        }
        sparse_copy(&src, &dst).unwrap();
        // Same length.
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), 8 << 20);
        // Contents at the data islands are preserved.
        let mut buf = [0u8; 8];
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open(&dst).unwrap();
        f.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf, [0xAA; 8]);
        f.read_exact_at(&mut buf, 4 << 20).unwrap();
        assert_eq!(buf, [0xBB; 8]);
        // The hole in between reads back as zeros (not left stale).
        f.read_exact_at(&mut buf, 2 << 20).unwrap();
        assert_eq!(buf, [0; 8]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
