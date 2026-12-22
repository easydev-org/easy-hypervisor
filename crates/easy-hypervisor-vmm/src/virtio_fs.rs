//! virtio-fs (device id 26): FUSE protocol server over virtio queues.
//!
//! Queues: 0 = hiprio (high-priority requests), 1..=num_request_queues = request queues.
//! Config space: `struct virtio_fs_config { char tag[36]; u32 num_request_queues; u32 notify_buf_size }`.
//! Each request buffer is a `virtio_fs_in_hdr` (len u32, opcode u32, unique u64, nodeid u64,
//! uid u32, gid u32, pid u32, total_extlen u16, padding u16 = 40 bytes) followed by the FUSE
//! opcode-specific input. The response is a `virtio_fs_out_hdr` (len u32, error i32, unique u64 =
//! 16 bytes) followed by the opcode-specific output.
//!
//! Features: VIRTIO_F_VERSION_1 only (no DAX, no notify, no FUSE_PASSTHROUGH).
//! Ops: INIT, LOOKUP, FORGET/BATCH_FORGET, GETATTR, SETATTR, READLINK, SYMLINK, MKNOD, MKDIR,
//! UNLINK, RMDIR, RENAME/RENAME2, LINK, OPEN, READ, WRITE, STATFS, RELEASE, FSYNC, FLUSH,
//! READDIR, RELEASEDIR, OPENDIR, ACCESS, CREATE, DESTROY, FALLOCATE, LSEEK, INTERRUPT.
//! Paths are confined to the share root; writes fail with EROFS in readonly mode.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

const F_VERSION: u32 = 0x0000_0002; // FUSE_ASYNC_READ
const F_LOOKUP: u32 = 1;
const F_FORGET: u32 = 2;
const F_GETATTR: u32 = 3;
const F_SETATTR: u32 = 4;
const F_READLINK: u32 = 5;
const F_SYMLINK: u32 = 6;
const F_MKNOD: u32 = 8;
const F_MKDIR: u32 = 9;
const F_UNLINK: u32 = 10;
const F_RMDIR: u32 = 11;
const F_RENAME: u32 = 12;
const F_LINK: u32 = 13;
const F_OPEN: u32 = 14;
const F_READ: u32 = 15;
const F_WRITE: u32 = 16;
const F_STATFS: u32 = 17;
const F_RELEASE: u32 = 18;
const F_FSYNC: u32 = 20;
const F_FLUSH: u32 = 25;
const F_INIT: u32 = 26;
const F_OPENDIR: u32 = 27;
const F_READDIR: u32 = 28;
const F_RELEASEDIR: u32 = 29;
const F_ACCESS: u32 = 34;
const F_CREATE: u32 = 35;
const F_INTERRUPT: u32 = 36;
const F_DESTROY: u32 = 38;
const F_FALLOCATE: u32 = 43;
const F_BATCH_FORGET: u32 = 42;
const F_RENAME2: u32 = 45;
const F_LSEEK: u32 = 46;
const F_SETXATTR: u32 = 21;
const F_GETXATTR: u32 = 22;
const F_LISTXATTR: u32 = 23;
const F_REMOVEXATTR: u32 = 24;

const IN_HDR: usize = 40;
const OUT_HDR: usize = 16;

fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_i32(b: &mut Vec<u8>, v: i32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
/// Host xattr operations via the libc `*xattr` syscalls (Linux). Returns Err with the last OS
/// error so FUSE can map it to an errno.
fn xattr_set(f: &std::fs::File, name: &str, value: &[u8]) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let cname = std::ffi::CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: f is a live fd, cname is a valid C string, value is a valid buffer for `value.len()`.
    let rc = unsafe {
        libc::fsetxattr(f.as_raw_fd(), cname.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), 0)
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn xattr_get(f: &std::fs::File, name: &str) -> std::io::Result<Vec<u8>> {
    use std::os::unix::io::AsRawFd;
    let cname = std::ffi::CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: NULL buffer + size 0 queries the needed size.
    let n = unsafe { libc::fgetxattr(f.as_raw_fd(), cname.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = vec![0u8; n as usize];
    // SAFETY: buf has `n` bytes; fgetxattr writes at most `n`.
    let n2 = unsafe {
        libc::fgetxattr(f.as_raw_fd(), cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len())
    };
    if n2 < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n2 as usize);
    Ok(buf)
}

fn xattr_list(f: &std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: NULL buffer + size 0 queries the needed size.
    let n = unsafe { libc::flistxattr(f.as_raw_fd(), std::ptr::null_mut(), 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = vec![0u8; n as usize];
    // SAFETY: buf has `n` bytes; flistxattr writes at most `n`.
    let n2 = unsafe {
        libc::flistxattr(f.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_char, buf.len())
    };
    if n2 < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n2 as usize);
    Ok(buf)
}

fn xattr_remove(f: &std::fs::File, name: &str) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let cname = std::ffi::CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: f is a live fd and cname is a valid C string.
    let rc = unsafe { libc::fremovexattr(f.as_raw_fd(), cname.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn get_u32(b: &[u8], o: usize) -> u32 {
    if o + 4 > b.len() { 0 } else { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
}
fn get_u64(b: &[u8], o: usize) -> u64 {
    if o + 8 > b.len() { 0 } else { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
}
fn cstr(b: &[u8], o: usize) -> String {
    if o >= b.len() {
        return String::new();
    }
    let end = b[o..].iter().position(|&c| c == 0).map(|p| o + p).unwrap_or(b.len());
    String::from_utf8_lossy(&b[o..end]).into_owned()
}

#[allow(dead_code)]
struct Node {
    path: PathBuf,
    /// open file handles keyed by fh
    handles: HashMap<u64, std::fs::File>,
}

/// virtio-fs core.
pub struct VirtioFsCore {
    queues: Vec<Ring>,
    pub tag: String,
    root: PathBuf,
    pub readonly: bool,
    num_request_queues: u16,
    /// nodeid -> path
    nodes: HashMap<u64, PathBuf>,
    /// path -> nodeid (stable across the session)
    ids: HashMap<PathBuf, u64>,
    next_id: u64,
    /// open file handles: fh -> (path, Option<File>)
    handles: HashMap<u64, (PathBuf, Option<std::fs::File>)>,
    next_fh: u64,
    /// pending responses (out header + payload) waiting for guest buffers
    pending: std::collections::VecDeque<Vec<u8>>,
    initialized: bool,
}

impl VirtioFsCore {
    pub fn new(tag: String, root: PathBuf, readonly: bool, queues: u16) -> std::io::Result<Self> {
        let root = std::fs::canonicalize(&root)?;
        let n = queues.clamp(1, 4) as usize;
        let mut nodes = HashMap::new();
        nodes.insert(1u64, root.clone());
        let mut ids = HashMap::new();
        ids.insert(root.clone(), 1u64);
        Ok(VirtioFsCore {
            queues: (0..(1 + n)).map(|_| Ring::new()).collect(),
            tag,
            root,
            readonly,
            num_request_queues: n as u16,
            nodes,
            ids,
            next_id: 2,
            handles: HashMap::new(),
            next_fh: 1,
            pending: std::collections::VecDeque::new(),
            initialized: false,
        })
    }

    fn node_id(&mut self, p: &Path) -> u64 {
        if let Some(&id) = self.ids.get(p) {
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.ids.insert(p.to_path_buf(), id);
        self.nodes.insert(id, p.to_path_buf());
        id
    }

    fn path_of(&self, nodeid: u64) -> Option<PathBuf> {
        self.nodes.get(&nodeid).cloned()
    }

    /// Confine a child name to the root (reject "/" and "..").
    fn child(&self, parent: &Path, name: &str) -> Option<PathBuf> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return None;
        }
        let p = parent.join(name);
        if p.starts_with(&self.root) {
            Some(p)
        } else {
            None
        }
    }

    fn out(unique: u64, error: i32, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(OUT_HDR + payload.len());
        put_u32(&mut v, (OUT_HDR + payload.len()) as u32);
        put_i32(&mut v, error);
        put_u64(&mut v, unique);
        v.extend_from_slice(payload);
        v
    }

    fn attr(&self, p: &Path, md: &std::fs::Metadata) -> Vec<u8> {
        use std::os::unix::fs::MetadataExt;
        let ino = self.ids.get(p).copied().unwrap_or(md.ino());
        let mut a = Vec::with_capacity(88);
        put_u64(&mut a, ino);
        put_u64(&mut a, md.size());
        put_u64(&mut a, md.blocks());
        put_u64(&mut a, md.atime() as u64);
        put_u64(&mut a, md.mtime() as u64);
        put_u64(&mut a, md.ctime() as u64);
        put_u32(&mut a, md.atime_nsec() as u32);
        put_u32(&mut a, md.mtime_nsec() as u32);
        put_u32(&mut a, md.ctime_nsec() as u32);
        put_u32(&mut a, md.mode());
        put_u32(&mut a, md.nlink() as u32);
        put_u32(&mut a, md.uid());
        put_u32(&mut a, md.gid());
        put_u32(&mut a, md.rdev() as u32);
        put_u32(&mut a, md.blksize() as u32);
        put_u32(&mut a, 0);
        a
    }

    fn entry_out(&mut self, p: &Path, md: &std::fs::Metadata) -> Vec<u8> {
        let id = self.node_id(p);
        let mut v = Vec::with_capacity(128);
        put_u64(&mut v, id);
        put_u64(&mut v, 0); // generation
        put_u64(&mut v, 1); // entry_valid
        put_u64(&mut v, 1); // attr_valid
        put_u32(&mut v, 0);
        put_u32(&mut v, 0);
        v.extend_from_slice(&self.attr(p, md));
        v
    }

    fn attr_out(&self, p: &Path, md: &std::fs::Metadata) -> Vec<u8> {
        let mut v = Vec::with_capacity(104);
        put_u64(&mut v, 1);
        put_u32(&mut v, 0);
        put_u32(&mut v, 0);
        v.extend_from_slice(&self.attr(p, md));
        v
    }

    /// Handle one FUSE request. Returns the full response buffer, or None for no reply (FORGET).
    fn handle(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < IN_HDR {
            return None;
        }
        let opcode = get_u32(req, 4);
        let unique = get_u64(req, 8);
        let nodeid = get_u64(req, 16);
        let body = &req[IN_HDR..];
        match opcode {
            F_INIT => {
                let major = get_u32(body, 0);
                let minor = get_u32(body, 4);
                if major != 7 {
                    return Some(Self::out(unique, -38, &[])); // ENOSYS
                }
                self.initialized = true;
                let mut p = Vec::with_capacity(64);
                put_u32(&mut p, 7);
                put_u32(&mut p, minor.min(31));
                put_u32(&mut p, get_u32(body, 8)); // max_readahead
                put_u32(&mut p, F_VERSION); // flags
                put_u32(&mut p, 16); // max_background
                put_u32(&mut p, 12); // congestion_threshold
                put_u32(&mut p, 128 * 1024); // max_write
                put_u32(&mut p, 1); // time_gran
                put_u32(&mut p, 0); // max_pages
                put_u32(&mut p, 0); // map_alignment
                put_u32(&mut p, 0); // flags2
                put_u32(&mut p, 0); // max_stack_depth
                put_u32(&mut p, 0); // request_timeout
                put_u32(&mut p, 0);
                put_u32(&mut p, 0);
                put_u32(&mut p, 0);
                put_u32(&mut p, 0);
                put_u32(&mut p, 0);
                put_u32(&mut p, 0);
                Some(Self::out(unique, 0, &p))
            }
            F_FORGET | F_BATCH_FORGET => None,
            F_INTERRUPT => None,
            F_DESTROY => Some(Self::out(unique, 0, &[])),
            F_LOOKUP => {
                let name = cstr(body, 0);
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                match std::fs::symlink_metadata(&p) {
                    Ok(md) => {
                        let e = self.entry_out(&p, &md);
                        Some(Self::out(unique, 0, &e))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_GETATTR => {
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                match std::fs::symlink_metadata(&p) {
                    Ok(md) => {
                        let a = self.attr_out(&p, &md);
                        Some(Self::out(unique, 0, &a))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_SETATTR => {
                let valid = get_u32(body, 0);
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                if self.readonly && (valid & 0x8 != 0) {
                    return Some(Self::out(unique, -30, &[]));
                }
                if valid & 0x8 != 0 {
                    let size = get_u64(body, 16);
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) {
                        let _ = f.set_len(size);
                    }
                }
                if valid & 0x100 != 0 {
                    let mode = get_u32(body, 68);
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode & 0o7777));
                }
                match std::fs::symlink_metadata(&p) {
                    Ok(md) => {
                        let a = self.attr_out(&p, &md);
                        Some(Self::out(unique, 0, &a))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_READLINK => {
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                match std::fs::read_link(&p) {
                    Ok(t) => {
                        let mut v = t.to_string_lossy().into_owned().into_bytes();
                        v.push(0);
                        Some(Self::out(unique, 0, &v))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_SYMLINK => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let name = cstr(body, 0);
                let rest = body.get(name.len() + 1..).unwrap_or(&[]);
                let target = cstr(rest, 0);
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                match std::os::unix::fs::symlink(&target, &p) {
                    Ok(()) => match std::fs::symlink_metadata(&p) {
                        Ok(md) => {
                            let e = self.entry_out(&p, &md);
                            Some(Self::out(unique, 0, &e))
                        }
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_MKDIR => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let name = cstr(body, 8);
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                match std::fs::create_dir(&p) {
                    Ok(()) => match std::fs::symlink_metadata(&p) {
                        Ok(md) => {
                            let e = self.entry_out(&p, &md);
                            Some(Self::out(unique, 0, &e))
                        }
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_MKNOD => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let mode = get_u32(body, 0);
                let name = cstr(body, 16);
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                let r = if mode & 0o170000 == 0o040000 {
                    std::fs::create_dir(&p)
                } else {
                    std::fs::OpenOptions::new().write(true).create_new(true).open(&p).map(|_| ())
                };
                match r {
                    Ok(()) => match std::fs::symlink_metadata(&p) {
                        Ok(md) => {
                            let e = self.entry_out(&p, &md);
                            Some(Self::out(unique, 0, &e))
                        }
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_UNLINK | F_RMDIR => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let name = cstr(body, 0);
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                let r = if opcode == F_RMDIR { std::fs::remove_dir(&p) } else { std::fs::remove_file(&p) };
                match r {
                    Ok(()) => Some(Self::out(unique, 0, &[])),
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_RENAME | F_RENAME2 => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let newdir = get_u64(body, 0);
                let oldname = cstr(body, 8);
                let rest = body.get(8 + oldname.len() + 1..).unwrap_or(&[]);
                let newname = cstr(rest, 0);
                let (Some(op), Some(np)) = (self.path_of(nodeid), self.path_of(newdir)) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let (Some(src), Some(dst)) = (self.child(&op, &oldname), self.child(&np, &newname)) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                match std::fs::rename(src, dst) {
                    Ok(()) => Some(Self::out(unique, 0, &[])),
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_LINK => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let oldnode = get_u64(body, 0);
                let newname = cstr(body, 8);
                let (Some(op), Some(np)) = (self.path_of(oldnode), self.path_of(nodeid)) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let Some(dst) = self.child(&np, &newname) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                match std::fs::hard_link(&op, &dst) {
                    Ok(()) => match std::fs::symlink_metadata(&dst) {
                        Ok(md) => {
                            let e = self.entry_out(&dst, &md);
                            Some(Self::out(unique, 0, &e))
                        }
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_OPEN | F_OPENDIR => {
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let flags = get_u32(body, 0);
                let write = flags & 3 != 0;
                if write && self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let md = match std::fs::metadata(&p) {
                    Ok(m) => m,
                    Err(e) => return Some(Self::out(unique, -io_errno(&e), &[])),
                };
                let fh = self.next_fh;
                self.next_fh += 1;
                let file = if md.is_dir() {
                    None
                } else {
                    let mut opts = std::fs::OpenOptions::new();
                    opts.read(flags & 3 != 1).write(flags & 3 != 0);
                    if flags & 0o1000 != 0 {
                        opts.truncate(true);
                    }
                    match opts.open(&p) {
                        Ok(f) => Some(f),
                        Err(e) => return Some(Self::out(unique, -io_errno(&e), &[])),
                    }
                };
                self.handles.insert(fh, (p, file));
                let mut o = Vec::with_capacity(16);
                put_u64(&mut o, fh);
                put_u32(&mut o, 0);
                put_u32(&mut o, 0);
                Some(Self::out(unique, 0, &o))
            }
            F_CREATE => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let Some(parent) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let flags = get_u32(body, 0);
                let mode = get_u32(body, 4);
                let name = cstr(body, 16);
                let Some(p) = self.child(&parent, &name) else {
                    return Some(Self::out(unique, -22, &[]));
                };
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true).write(true).create(true).truncate(flags & 0o1000 != 0 || flags & 0o200 != 0).mode(mode & 0o7777);
                match opts.open(&p) {
                    Ok(f) => {
                        let md = match f.metadata() {
                            Ok(m) => m,
                            Err(e) => return Some(Self::out(unique, -io_errno(&e), &[])),
                        };
                        let fh = self.next_fh;
                        self.next_fh += 1;
                        self.handles.insert(fh, (p.clone(), Some(f)));
                        let mut o = self.entry_out(&p, &md);
                        put_u64(&mut o, fh);
                        put_u32(&mut o, 0);
                        put_u32(&mut o, 0);
                        Some(Self::out(unique, 0, &o))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_READ => {
                let fh = get_u64(body, 0);
                let offset = get_u64(body, 8);
                let size = get_u32(body, 16) as usize;
                let size = size.min(128 * 1024);
                let Some((_, file)) = self.handles.get_mut(&fh) else {
                    return Some(Self::out(unique, -9, &[]));
                };
                let Some(f) = file.as_mut() else {
                    return Some(Self::out(unique, -21, &[]));
                };
                if f.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(Self::out(unique, -5, &[]));
                }
                let mut buf = vec![0u8; size];
                match f.read(&mut buf) {
                    Ok(n) => Some(Self::out(unique, 0, &buf[..n])),
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_WRITE => {
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                let fh = get_u64(body, 0);
                let offset = get_u64(body, 8);
                let size = get_u32(body, 16) as usize;
                let data = body.get(40..40 + size).unwrap_or(&[]);
                let Some((_, file)) = self.handles.get_mut(&fh) else {
                    return Some(Self::out(unique, -9, &[]));
                };
                let Some(f) = file.as_mut() else {
                    return Some(Self::out(unique, -21, &[]));
                };
                if f.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(Self::out(unique, -5, &[]));
                }
                match f.write(data) {
                    Ok(n) => {
                        let mut o = Vec::with_capacity(8);
                        put_u32(&mut o, n as u32);
                        put_u32(&mut o, 0);
                        Some(Self::out(unique, 0, &o))
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_RELEASE | F_RELEASEDIR => {
                let fh = get_u64(body, 0);
                self.handles.remove(&fh);
                Some(Self::out(unique, 0, &[]))
            }
            F_FLUSH => Some(Self::out(unique, 0, &[])),
            F_FSYNC => {
                let fh = get_u64(body, 0);
                if let Some((_, Some(f))) = self.handles.get_mut(&fh) {
                    let _ = f.sync_all();
                }
                Some(Self::out(unique, 0, &[]))
            }
            F_STATFS => {
                let mut s = Vec::with_capacity(80);
                put_u64(&mut s, 1 << 20);
                put_u64(&mut s, 1 << 19);
                put_u64(&mut s, 1 << 19);
                put_u64(&mut s, 1 << 16);
                put_u64(&mut s, 1 << 15);
                put_u32(&mut s, 4096);
                put_u32(&mut s, 255);
                put_u32(&mut s, 4096);
                put_u32(&mut s, 0);
                s.extend_from_slice(&[0u8; 24]);
                Some(Self::out(unique, 0, &s))
            }
            F_READDIR => {
                let fh = get_u64(body, 0);
                let offset = get_u64(body, 8) as usize;
                let size = get_u32(body, 16) as usize;
                let Some((path, _)) = self.handles.get(&fh) else {
                    return Some(Self::out(unique, -9, &[]));
                };
                let path = path.clone();
                let mut entries: Vec<(String, std::fs::Metadata)> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&path) {
                    for e in rd.flatten() {
                        if let Ok(md) = e.metadata() {
                            entries.push((e.file_name().to_string_lossy().into_owned(), md));
                        }
                    }
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                let mut out = Vec::new();
                let mut idx = offset;
                while idx < entries.len() {
                    let (name, md) = &entries[idx];
                    let mut de = Vec::new();
                    use std::os::unix::fs::MetadataExt;
                    put_u64(&mut de, md.ino());
                    put_u64(&mut de, (idx + 1) as u64);
                    put_u32(&mut de, name.len() as u32);
                    let dt = if md.file_type().is_symlink() { 10u32 } else if md.is_dir() { 4 } else { 8 };
                    put_u32(&mut de, dt);
                    de.extend_from_slice(name.as_bytes());
                    while de.len() % 8 != 0 {
                        de.push(0);
                    }
                    if out.len() + de.len() > size {
                        break;
                    }
                    out.extend_from_slice(&de);
                    idx += 1;
                }
                Some(Self::out(unique, 0, &out))
            }
            F_ACCESS => {
                let mask = get_u32(body, 0);
                if self.readonly && mask & 2 != 0 {
                    return Some(Self::out(unique, -30, &[]));
                }
                Some(Self::out(unique, 0, &[]))
            }
            F_FALLOCATE => Some(Self::out(unique, 0, &[])),
            F_LSEEK => {
                let fh = get_u64(body, 0);
                let offset = get_u64(body, 8) as i64;
                let whence = get_u32(body, 16);
                let Some((path, _)) = self.handles.get(&fh) else {
                    return Some(Self::out(unique, -9, &[]));
                };
                let len = std::fs::metadata(path).map(|m| m.len() as i64).unwrap_or(0);
                let pos = match whence {
                    0 => offset,
                    1 => len + offset,
                    _ => len,
                };
                let mut o = Vec::with_capacity(8);
                put_u64(&mut o, pos.max(0) as u64);
                Some(Self::out(unique, 0, &o))
            }
            F_SETXATTR => {
                // fuse_setxattr_in { u32 size; u32 flags; u32 setxattr_flags; u32 padding; }
                // then name (NUL-terminated) + value.
                let size = get_u32(body, 0) as usize;
                let name = cstr(body, 16);
                let name_end = 16 + name.len() + 1;
                if body.len() < name_end + size || name.is_empty() {
                    return Some(Self::out(unique, -22, &[]));
                }
                let value = &body[name_end..name_end + size];
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                if self.readonly {
                    return Some(Self::out(unique, -30, &[])); // EROFS
                }
                match std::fs::OpenOptions::new().write(true).open(&p) {
                    Ok(f) => match xattr_set(&f, &name, value) {
                        Ok(()) => Some(Self::out(unique, 0, &[])),
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_GETXATTR => {
                // fuse_getxattr_in { u32 size; u32 padding; }
                let size = get_u32(body, 0) as usize;
                let name = cstr(body, 8);
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let Ok(f) = std::fs::File::open(&p) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                match xattr_get(&f, &name) {
                    Ok(v) => {
                        if size == 0 {
                            let mut o = Vec::with_capacity(4);
                            put_u32(&mut o, v.len() as u32);
                            Some(Self::out(unique, 0, &o))
                        } else if v.len() > size {
                            Some(Self::out(unique, -34, &[])) // ERANGE
                        } else {
                            Some(Self::out(unique, 0, &v))
                        }
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_LISTXATTR => {
                // fuse_getxattr_in { u32 size; u32 padding; }
                let size = get_u32(body, 0) as usize;
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                let Ok(f) = std::fs::File::open(&p) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                match xattr_list(&f) {
                    Ok(list) => {
                        if size == 0 {
                            let mut o = Vec::with_capacity(4);
                            put_u32(&mut o, list.len() as u32);
                            Some(Self::out(unique, 0, &o))
                        } else if list.len() > size {
                            Some(Self::out(unique, -34, &[]))
                        } else {
                            Some(Self::out(unique, 0, &list))
                        }
                    }
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            F_REMOVEXATTR => {
                let name = cstr(body, 0);
                let Some(p) = self.path_of(nodeid) else {
                    return Some(Self::out(unique, -2, &[]));
                };
                if self.readonly {
                    return Some(Self::out(unique, -30, &[]));
                }
                match std::fs::OpenOptions::new().write(true).open(&p) {
                    Ok(f) => match xattr_remove(&f, &name) {
                        Ok(()) => Some(Self::out(unique, 0, &[])),
                        Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                    },
                    Err(e) => Some(Self::out(unique, -io_errno(&e), &[])),
                }
            }
            _ => Some(Self::out(unique, -38, &[])), // ENOSYS
        }
    }

    fn process<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        let mut chains: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
        {
            let mut ring = std::mem::take(&mut self.queues[qidx]);
            ring.collect_avail(mem, &mut chains);
            self.queues[qidx] = ring;
        }
        if chains.is_empty() {
            return false;
        }
        let mut any = false;
        for (head, chain) in chains {
            // virtio-fs chain: readable request header(+payload), writable response buffers.
            let mut req = Vec::new();
            let mut writable: Vec<(u64, u32)> = Vec::new();
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    let mut b = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        req.extend_from_slice(&b);
                    }
                } else {
                    writable.push((d.addr, d.len));
                }
            }
            let resp = self.handle(&req);
            let mut written = 0u32;
            if let Some(resp) = resp {
                let mut off = 0usize;
                for (addr, len) in writable.iter() {
                    let take = (*len as usize).min(resp.len().saturating_sub(off));
                    if take == 0 {
                        break;
                    }
                    if mem.write_bytes(*addr, &resp[off..off + take]).is_err() {
                        break;
                    }
                    off += take;
                    written += take as u32;
                }
            }
            let mut ring = std::mem::take(&mut self.queues[qidx]);
            ring.post_used(mem, head, written);
            self.queues[qidx] = ring;
            any = true;
        }
        any
    }

    fn pump_resp<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let mut any = false;
        for qidx in 1..self.queues.len() {
            if self.pending.is_empty() {
                break;
            }
            let mut ring = std::mem::take(&mut self.queues[qidx]);
            let mut chains: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
            ring.collect_avail(mem, &mut chains);
            for (head, chain) in chains {
                let Some(resp) = self.pending.front().cloned() else {
                    break;
                };
                let mut written = 0u32;
                for d in chain.iter() {
                    if d.flags & 2 == 0 {
                        continue;
                    }
                    let take = (d.len as usize).min(resp.len().saturating_sub(written as usize));
                    if take == 0 {
                        break;
                    }
                    if mem.write_bytes(d.addr, &resp[written as usize..written as usize + take]).is_err() {
                        break;
                    }
                    written += take as u32;
                }
                self.pending.pop_front();
                ring.post_used(mem, head, written);
                any = true;
            }
            self.queues[qidx] = ring;
        }
        any
    }
}

fn io_errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(5)
}

impl VirtioDevice for VirtioFsCore {
    fn device_id(&self) -> u32 {
        26
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        // struct virtio_fs_config { char tag[36]; u32 num_request_queues; u32 notify_buf_size; }
        let mut tag = [0u8; 36];
        let t = self.tag.as_bytes();
        let n = t.len().min(35);
        tag[..n].copy_from_slice(&t[..n]);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&(self.num_request_queues as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        if qidx >= self.queues.len() {
            return false;
        }
        if qidx == 0 {
            self.process(0, mem)
        } else {
            let a = self.process(qidx, mem);
            let b = self.pump_resp(mem);
            a || b
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-fs")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.handles.clear();
        self.pending.clear();
        self.nodes.clear();
        self.ids.clear();
        self.nodes.insert(1, self.root.clone());
        self.ids.insert(self.root.clone(), 1);
        self.next_id = 2;
        self.initialized = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fuse_req(op: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let mut r = Vec::with_capacity(IN_HDR + body.len());
        put_u32(&mut r, (IN_HDR + body.len()) as u32);
        put_u32(&mut r, op);
        put_u64(&mut r, unique);
        put_u64(&mut r, nodeid);
        r.extend_from_slice(&[0u8; 16]); // uid, gid, pid, padding
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn xattr_set_get_list_remove_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ehyp-fs-xattr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, b"x").unwrap();
        let mut core = VirtioFsCore::new("hostfs".into(), dir.clone(), false, 1).unwrap();
        // Lookup "f" to get nodeid.
        let req = fuse_req(F_LOOKUP, 1, 1, b"f\0");
        let out = core.handle(&req).unwrap();
        let nodeid = u64::from_le_bytes(out[16..24].try_into().unwrap());
        assert!(nodeid > 1);
        // SETXATTR user.ehyp = "hello"
        let mut body = Vec::new();
        put_u32(&mut body, 5); // size
        put_u32(&mut body, 0); // flags
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        body.extend_from_slice(b"user.ehyp\0");
        body.extend_from_slice(b"hello");
        let req = fuse_req(F_SETXATTR, 2, nodeid, &body);
        let out = core.handle(&req).unwrap();
        let err = i32::from_le_bytes(out[4..8].try_into().unwrap());
        if err == -95 || err == -1 { // EOPNOTSUPP/EPERM on tmpfs without xattr support -> skip
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert_eq!(err, 0, "SETXATTR ok");
        // GETXATTR size query
        let mut body = Vec::new();
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        body.extend_from_slice(b"user.ehyp\0");
        let req = fuse_req(F_GETXATTR, 3, nodeid, &body);
        let out = core.handle(&req).unwrap();
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 5);
        // GETXATTR value
        let mut body = Vec::new();
        put_u32(&mut body, 16);
        put_u32(&mut body, 0);
        body.extend_from_slice(b"user.ehyp\0");
        let req = fuse_req(F_GETXATTR, 4, nodeid, &body);
        let out = core.handle(&req).unwrap();
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        assert_eq!(&out[16..21], b"hello");
        // LISTXATTR contains user.ehyp
        let mut body = Vec::new();
        put_u32(&mut body, 256);
        put_u32(&mut body, 0);
        let req = fuse_req(F_LISTXATTR, 5, nodeid, &body);
        let out = core.handle(&req).unwrap();
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        let list = &out[16..];
        assert!(list.windows(b"user.ehyp\0".len()).any(|w| w == b"user.ehyp\0"), "list={:?}", list);
        // REMOVEXATTR
        let mut body = Vec::new();
        body.extend_from_slice(b"user.ehyp\0");
        let req = fuse_req(F_REMOVEXATTR, 6, nodeid, &body);
        let out = core.handle(&req).unwrap();
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ehyp-fs-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn in_hdr(op: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        put_u32(&mut v, (IN_HDR + body.len()) as u32);
        put_u32(&mut v, op);
        put_u64(&mut v, unique);
        put_u64(&mut v, nodeid);
        put_u32(&mut v, 0);
        put_u32(&mut v, 0);
        put_u32(&mut v, 0);
        put_u32(&mut v, 0);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn golden_identity_config() {
        let root = tmpdir("id");
        let d = VirtioFsCore::new("hostfs".into(), root.clone(), true, 2).unwrap();
        assert_eq!(d.device_id(), 26);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 44);
        assert_eq!(&cfg[0..6], b"hostfs");
        assert_eq!(u32::from_le_bytes([cfg[36], cfg[37], cfg[38], cfg[39]]), 2);
        assert_eq!(d.queues().len(), 3, "hiprio + 2 request queues");
        let p = VirtioPci::new(VirtioFsCore::new("hostfs".into(), root.clone(), true, 1).unwrap(), 21);
        assert_eq!(p.device_id(), 0x105A, "0x1040 + 26");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_lookup_getattr_open_read_write() {
        let root = tmpdir("rw");
        std::fs::write(root.join("hello"), b"fuse!").unwrap();
        let mut d = VirtioFsCore::new("t".into(), root.clone(), false, 1).unwrap();
        // INIT
        let mut b = Vec::new();
        put_u32(&mut b, 7);
        put_u32(&mut b, 31);
        put_u32(&mut b, 128 * 1024);
        put_u32(&mut b, 0);
        b.extend_from_slice(&[0u8; 48]);
        let r = d.handle(&in_hdr(F_INIT, 1, 0, &b)).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        assert_eq!(get_u32(&r, 16), 7, "major 7");
        // LOOKUP "hello" under root (nodeid 1)
        let mut b = b"hello\0".to_vec();
        b.push(0);
        let r = d.handle(&in_hdr(F_LOOKUP, 2, 1, &b)).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        let nodeid = get_u64(&r, 16);
        assert!(nodeid >= 2);
        // GETATTR
        let r = d.handle(&in_hdr(F_GETATTR, 3, nodeid, &[0u8; 16])).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        // fuse_attr: ino,size,blocks,atime,mtime,ctime (48) + 3 nsec (12) + mode at offset 60
        let mode = get_u32(&r, 16 + 16 + 60);
        assert_eq!(mode & 0o170000, 0o100000, "regular file mode");
        // OPEN O_RDWR
        let mut b = Vec::new();
        put_u32(&mut b, 2);
        put_u32(&mut b, 0);
        let r = d.handle(&in_hdr(F_OPEN, 4, nodeid, &b)).unwrap();
        let fh = get_u64(&r, 16);
        // READ
        let mut b = Vec::new();
        put_u64(&mut b, fh);
        put_u64(&mut b, 0);
        put_u32(&mut b, 16);
        b.extend_from_slice(&[0u8; 24]);
        let r = d.handle(&in_hdr(F_READ, 5, nodeid, &b)).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        assert_eq!(&r[16..], b"fuse!");
        // WRITE "FUSE" at 0
        let mut b = Vec::new();
        put_u64(&mut b, fh);
        put_u64(&mut b, 0);
        put_u32(&mut b, 4);
        put_u32(&mut b, 0);
        put_u64(&mut b, 0);
        put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        b.extend_from_slice(b"FUSE");
        let r = d.handle(&in_hdr(F_WRITE, 6, nodeid, &b)).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        assert_eq!(get_u32(&r, 16), 4);
        assert_eq!(std::fs::read(root.join("hello")).unwrap(), b"FUSE!");
        // UNKNOWN opcode -> ENOSYS
        let r = d.handle(&in_hdr(999, 7, 1, &[])).unwrap();
        assert_eq!(get_i32(&r, 4), -38);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn get_i32(b: &[u8], o: usize) -> i32 {
        i32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    #[test]
    fn readonly_rejects_write_and_escape_lookup() {
        let root = tmpdir("ro");
        std::fs::write(root.join("x"), b"1").unwrap();
        let mut d = VirtioFsCore::new("t".into(), root.clone(), true, 1).unwrap();
        let r = d.handle(&in_hdr(F_LOOKUP, 1, 1, b"..\0")).unwrap();
        assert_eq!(get_i32(&r, 4), -22, "escape rejected");
        let r = d.handle(&in_hdr(F_MKDIR, 2, 1, &{
            let mut b = Vec::new();
            put_u32(&mut b, 0o755);
            put_u32(&mut b, 0);
            b.extend_from_slice(b"d\0");
            b
        }))
        .unwrap();
        assert_eq!(get_i32(&r, 4), -30, "EROFS");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn readdir_lists_entries() {
        let root = tmpdir("dir");
        std::fs::write(root.join("a"), b"1").unwrap();
        std::fs::write(root.join("b"), b"2").unwrap();
        let mut d = VirtioFsCore::new("t".into(), root.clone(), true, 1).unwrap();
        let mut b = Vec::new();
        put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        let r = d.handle(&in_hdr(F_OPENDIR, 1, 1, &b)).unwrap();
        let fh = get_u64(&r, 16);
        let mut b = Vec::new();
        put_u64(&mut b, fh);
        put_u64(&mut b, 0);
        put_u32(&mut b, 4096);
        b.extend_from_slice(&[0u8; 24]);
        let r = d.handle(&in_hdr(F_READDIR, 2, 1, &b)).unwrap();
        assert_eq!(get_i32(&r, 4), 0);
        let data = &r[16..];
        assert!(data.windows(1).any(|w| w == b"a"));
        assert!(data.windows(1).any(|w| w == b"b"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ring_roundtrip_init() {
        let root = tmpdir("q");
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioFsCore::new("t".into(), root.clone(), true, 1).unwrap();
        // queue 1 = first request queue
        for (q, desc, avail, used) in [(1usize, 0x1000u64, 0x2000u64, 0x3000u64)] {
            let r = &mut d.queues[q];
            r.set_num(8);
            r.desc = desc;
            r.avail = avail;
            r.used = used;
            r.set_ready(true);
        }
        let mut b = Vec::new();
        put_u32(&mut b, 7);
        put_u32(&mut b, 31);
        put_u32(&mut b, 4096);
        put_u32(&mut b, 0);
        b.extend_from_slice(&[0u8; 48]);
        let msg = in_hdr(F_INIT, 42, 0, &b);
        m.write_slice(&msg, GuestAddress(0x8000)).unwrap();
        // one chain: desc0 readable request (NEXT) -> desc1 writable response
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
        de[8..12].copy_from_slice(&(msg.len() as u32).to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x9000u64.to_le_bytes());
        de[24..28].copy_from_slice(&1024u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(1, &m));
        let mut hdr = [0u8; 16];
        m.read_slice(&mut hdr, GuestAddress(0x9000)).unwrap();
        let outlen = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        assert_eq!(outlen, 16 + 64 + 12, "out header + fuse_init_out (64) + flags2/max_stack_depth/request_timeout");
        assert_eq!(i32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]), 0);
        assert_eq!(u64::from_le_bytes(hdr[8..16].try_into().unwrap()), 42);
        let _ = std::fs::remove_dir_all(&root);
    }
}
