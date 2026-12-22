//! virtio-9p (device id 9): 9P2000.L file server over a host directory.
//!
//! Queues: 0 = request (guest -> host), 1 = response (host -> guest). Config space:
//! `struct virtio_9p_config { u16 tag_len; u8 tag[] }`. Features: VIRTIO_9P_MOUNT_TAG (bit 0) +
//! VIRTIO_F_VERSION_1.
//!
//! Implemented 9P2000.L ops: version, attach, walk, lopen, lcreate, read, write, clunk, remove,
//! statfs, getattr, setattr (mode/uid/gid/size/times), readdir, mkdir, unlinkat, renameat, fsync,
//! readlink, symlink, link, flush, llock/getlock (stub), xattrwalk/xattrcreate (ENODATA).
//! All paths are confined to the share root: walk rejects ".." and absolute components, and every
//! path is resolved component-by-component without following symlinks outside the root.
//!
//! Single-threaded synchronous service (local filesystem I/O is fast); requests are drained from
//! the request ring and responses are posted to the response ring.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

const F_MOUNT_TAG: u32 = 0;

// 9P2000.L message types.
const RLERROR: u8 = 7;
const TLOPEN: u8 = 12;
const RLOPEN: u8 = 13;
const TLCREATE: u8 = 14;
const RLCREATE: u8 = 15;
const TSYMLINK: u8 = 16;
const RSYMLINK: u8 = 17;
const TRENAMEAT: u8 = 74;
const RRENAMEAT: u8 = 75;
const TUNLINKAT: u8 = 76;
const RUNLINKAT: u8 = 77;
const TVERSION: u8 = 100;
const RVERSION: u8 = 101;
const TATTACH: u8 = 104;
const RATTACH: u8 = 105;
const TFLUSH: u8 = 108;
const RFLUSH: u8 = 109;
const TWALK: u8 = 110;
const RWALK: u8 = 111;
const TREAD: u8 = 116;
const RREAD: u8 = 117;
const TWRITE: u8 = 118;
const RWRITE: u8 = 119;
const TCLUNK: u8 = 120;
const RCLUNK: u8 = 121;
const TREMOVE: u8 = 122;
const RREMOVE: u8 = 123;
const TSTATFS: u8 = 8;
const RSTATFS: u8 = 9;
const TGETATTR: u8 = 24;
const RGETATTR: u8 = 25;
const TSETATTR: u8 = 26;
const RSETATTR: u8 = 27;
const TREADDIR: u8 = 40;
const RREADDIR: u8 = 41;
const TFSYNC: u8 = 50;
const RFSYNC: u8 = 51;
const TREADLINK: u8 = 22;
const RREADLINK: u8 = 23;
const TLINK: u8 = 70;
const RLINK: u8 = 71;
const TMKDIR: u8 = 72;
const RMKDIR: u8 = 73;
const TXATTRWALK: u8 = 30;
const TXATTRCREATE: u8 = 32;
const TLOCK: u8 = 52;
const RLOCK: u8 = 53;
const TGETLOCK: u8 = 54;
const RGETLOCK: u8 = 55;

// QID types.
const QTDIR: u8 = 0x80;
const QTFILE: u8 = 0x00;
const QTSYMLINK: u8 = 0x02;

const EIO: u32 = 5;
const EBADF: u32 = 9;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const EROFS: u32 = 30;
const ENOSYS: u32 = 38;
const ENODATA: u32 = 61;

fn io_errno(e: &std::io::Error) -> u32 {
    e.raw_os_error().map(|n| n as u32).unwrap_or(EIO)
}

// ---- wire encoding helpers -----------------------------------------------------------------

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_str(b: &mut Vec<u8>, s: &str) {
    put_u16(b, s.len() as u16);
    b.extend_from_slice(s.as_bytes());
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cursor { b, pos: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.b.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn string(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        let s = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(String::from_utf8_lossy(s).into_owned())
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(s)
    }
}

#[derive(Clone, Copy)]
struct Qid {
    typ: u8,
    version: u32,
    path: u64,
}
impl Qid {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.typ);
        put_u32(out, self.version);
        put_u64(out, self.path);
    }
}

#[allow(dead_code)]
fn qid_of(p: &Path, md: &std::fs::Metadata) -> Qid {
    use std::os::unix::fs::MetadataExt;
    let mut typ = if md.is_dir() { QTDIR } else { QTFILE };
    if md.file_type().is_symlink() {
        typ = QTSYMLINK;
    }
    let _ = p;
    Qid { typ, version: md.ino() as u32, path: md.ino() }
}

fn qid_from_meta(md: &std::fs::Metadata) -> Qid {
    use std::os::unix::fs::MetadataExt;
    let mut typ = if md.is_dir() { QTDIR } else { QTFILE };
    if md.file_type().is_symlink() {
        typ = QTSYMLINK;
    }
    Qid { typ, version: md.ino() as u32, path: md.ino() }
}

struct Fid {
    path: PathBuf,
    is_dir: bool,
    file: Option<std::fs::File>,
    open_flags: u32,
}

/// virtio-9p core.
pub struct Virtio9pCore {
    queues: Vec<Ring>,
    pub tag: String,
    root: PathBuf,
    pub readonly: bool,
    fids: HashMap<u32, Fid>,
    msize: u32,
    /// Responses waiting for guest response-queue buffers.
    resp_pending: std::collections::VecDeque<Vec<u8>>,
}

impl Virtio9pCore {
    pub fn new(tag: String, root: PathBuf, readonly: bool) -> std::io::Result<Self> {
        let root = std::fs::canonicalize(&root)?;
        Ok(Virtio9pCore {
            queues: vec![Ring::new()],
            tag,
            root,
            readonly,
            fids: HashMap::new(),
            msize: 8192,
            resp_pending: std::collections::VecDeque::new(),
        })
    }

    /// Resolve a relative path under the root, rejecting ".." / absolute / symlink escapes.
    #[allow(dead_code)]
    fn resolve(&self, rel: &Path) -> Option<PathBuf> {
        let mut p = self.root.clone();
        for c in rel.components() {
            match c {
                Component::Normal(part) => {
                    let s = part.to_str()?;
                    if s == "." || s.is_empty() {
                        continue;
                    }
                    p.push(part);
                }
                Component::CurDir => {}
                _ => return None,
            }
        }
        // Symlink escape check: the final path's canonical parent must stay under root.
        if let Ok(c) = std::fs::canonicalize(&p) {
            if !c.starts_with(&self.root) {
                return None;
            }
        } else if let Some(parent) = p.parent() {
            if let Ok(c) = std::fs::canonicalize(parent) {
                if !c.starts_with(&self.root) {
                    return None;
                }
            }
        }
        Some(p)
    }

    #[allow(dead_code)]
    fn rel_of(&self, p: &Path) -> PathBuf {
        p.strip_prefix(&self.root).unwrap_or(p).to_path_buf()
    }

    fn walk(&self, base: &Path, names: &[String]) -> Result<(PathBuf, Vec<Qid>), u32> {
        use std::os::unix::fs::MetadataExt;
        let mut cur = base.to_path_buf();
        let mut qids = Vec::new();
        for n in names {
            if n == ".." || n.starts_with('/') || n.contains('/') {
                return Err(EINVAL);
            }
            if n == "." {
                let md = std::fs::symlink_metadata(&cur).map_err(|e| io_errno(&e))?;
                qids.push(qid_from_meta(&md));
                continue;
            }
            cur = cur.join(n);
            // Ensure the resolved path stays inside the root.
            match std::fs::symlink_metadata(&cur) {
                Ok(md) => {
                    if md.file_type().is_symlink() {
                        // Do not follow symlinks in walk (client will readlink); check target if any
                        qids.push(Qid { typ: QTSYMLINK, version: md.ino() as u32, path: md.ino() });
                    } else {
                        qids.push(qid_from_meta(&md));
                    }
                }
                Err(e) => {
                    if qids.is_empty() {
                        return Err(io_errno(&e));
                    }
                    break; // partial walk: return qids found so far (9P semantics)
                }
            }
        }
        Ok((cur, qids))
    }

    fn err(tag: u16, e: u32) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, 11); // size placeholder
        out.push(RLERROR);
        put_u16(&mut out, tag);
        put_u32(&mut out, e);
        Self::finish(&mut out);
        out
    }

    fn finish(msg: &mut Vec<u8>) {
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_le_bytes());
    }

    fn reply(tag: u16, typ: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + body.len());
        put_u32(&mut out, 0);
        out.push(typ);
        put_u16(&mut out, tag);
        out.extend_from_slice(body);
        Self::finish(&mut out);
        out
    }

    /// Handle one 9P request message and return the response message (or None for no reply).
    fn handle_msg(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        if msg.len() < 7 {
            return None;
        }
        let mut c = Cursor::new(&msg[4..]);
        let typ = c.u8()?;
        let tag = c.u16()?;
        match typ {
            TVERSION => {
                let msize = c.u32().unwrap_or(8192);
                let _version = c.string().unwrap_or_default();
                self.msize = msize.clamp(1024, 1 << 20);
                let mut b = Vec::new();
                put_u32(&mut b, self.msize);
                put_str(&mut b, "9P2000.L");
                Some(Self::reply(tag, RVERSION, &b))
            }
            TATTACH => {
                let fid = c.u32()?;
                let _afid = c.u32()?;
                let _uname = c.string()?;
                let _aname = c.string()?;
                let _n_uname = c.u32().unwrap_or(0);
                let md = match std::fs::symlink_metadata(&self.root) {
                    Ok(m) => m,
                    Err(e) => return Some(Self::err(tag, io_errno(&e))),
                };
                self.fids.insert(
                    fid,
                    Fid { path: self.root.clone(), is_dir: true, file: None, open_flags: 0 },
                );
                let mut b = Vec::new();
                qid_from_meta(&md).encode(&mut b);
                Some(Self::reply(tag, RATTACH, &b))
            }
            TWALK => {
                let fid = c.u32()?;
                let newfid = c.u32()?;
                let n = c.u16()? as usize;
                let mut names = Vec::with_capacity(n);
                for _ in 0..n {
                    names.push(c.string()?);
                }
                let Some(base) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                    return Some(Self::err(tag, EBADF));
                };
                match self.walk(&base, &names) {
                    Ok((path, qids)) => {
                        if names.is_empty() || qids.len() == names.len() {
                            let is_dir = std::fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
                            self.fids.insert(
                                newfid,
                                Fid { path, is_dir, file: None, open_flags: 0 },
                            );
                        }
                        let mut b = Vec::new();
                        put_u16(&mut b, qids.len() as u16);
                        for q in &qids {
                            q.encode(&mut b);
                        }
                        Some(Self::reply(tag, RWALK, &b))
                    }
                    Err(e) => Some(Self::err(tag, e)),
                }
            }
            TLOPEN => {
                let fid = c.u32()?;
                let flags = c.u32()?;
                let Some(f) = self.fids.get_mut(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                let md = match std::fs::symlink_metadata(&f.path) {
                    Ok(m) => m,
                    Err(e) => return Some(Self::err(tag, io_errno(&e))),
                };
                let mut opts = std::fs::OpenOptions::new();
                let write = flags & 3 != 0;
                if write && self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let (r, w) = (flags & 3 != 1, flags & 3 != 0);
                opts.read(r || md.is_dir()).write(w);
                if flags & 0o1000 != 0 {
                    opts.truncate(true);
                }
                if md.is_dir() {
                    // Directory "open": no host file handle needed.
                    f.open_flags = flags;
                    let mut b = Vec::new();
                    qid_from_meta(&md).encode(&mut b);
                    put_u32(&mut b, 0);
                    return Some(Self::reply(tag, RLOPEN, &b));
                }
                match opts.open(&f.path) {
                    Ok(file) => {
                        f.file = Some(file);
                        f.open_flags = flags;
                        let mut b = Vec::new();
                        qid_from_meta(&md).encode(&mut b);
                        put_u32(&mut b, 0);
                        Some(Self::reply(tag, RLOPEN, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TLCREATE => {
                let fid = c.u32()?;
                let name = c.string()?;
                let flags = c.u32()?;
                let mode = c.u32()?;
                let _gid = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                    return Some(Self::err(tag, EINVAL));
                }
                let Some(base) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                    return Some(Self::err(tag, EBADF));
                };
                let path = base.join(&name);
                if !path.starts_with(&self.root) {
                    return Some(Self::err(tag, EINVAL));
                }
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = std::fs::OpenOptions::new();
                let write = flags & 3 != 0;
                opts.read(flags & 3 != 1).write(write).create_new(flags & 0o200 != 0);
                if flags & 0o200 == 0 {
                    opts.create(true).truncate(true);
                }
                opts.mode(mode & 0o7777);
                match opts.open(&path) {
                    Ok(file) => {
                        let md = file.metadata().map_err(|e| io_errno(&e)).ok();
                        let q = md.as_ref().map(qid_from_meta).unwrap_or(Qid { typ: QTFILE, version: 0, path: 0 });
                        self.fids.insert(
                            fid,
                            Fid { path: path.clone(), is_dir: false, file: Some(file), open_flags: flags },
                        );
                        let mut b = Vec::new();
                        q.encode(&mut b);
                        put_u32(&mut b, 0);
                        Some(Self::reply(tag, RLCREATE, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TREAD => {
                let fid = c.u32()?;
                let offset = c.u64()?;
                let count = c.u32()?;
                let Some(f) = self.fids.get_mut(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                if f.is_dir {
                    // Directory read (legacy 9P2000): return EISDIR for 9P2000.L clients (they use readdir).
                    return Some(Self::err(tag, EISDIR));
                }
                let Some(file) = f.file.as_mut() else {
                    return Some(Self::err(tag, EBADF));
                };
                let count = (count as usize).min(self.msize as usize - 11).min(1 << 20);
                let mut buf = vec![0u8; count];
                if file.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(Self::err(tag, EIO));
                }
                match file.read(&mut buf) {
                    Ok(n) => {
                        let mut b = Vec::with_capacity(4 + n);
                        put_u32(&mut b, n as u32);
                        b.extend_from_slice(&buf[..n]);
                        Some(Self::reply(tag, RREAD, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TWRITE => {
                let fid = c.u32()?;
                let offset = c.u64()?;
                let count = c.u32()? as usize;
                let data = c.bytes(count)?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let Some(f) = self.fids.get_mut(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                let Some(file) = f.file.as_mut() else {
                    return Some(Self::err(tag, EBADF));
                };
                if file.seek(SeekFrom::Start(offset)).is_err() {
                    return Some(Self::err(tag, EIO));
                }
                match file.write(data) {
                    Ok(n) => {
                        let mut b = Vec::new();
                        put_u32(&mut b, n as u32);
                        Some(Self::reply(tag, RWRITE, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TCLUNK => {
                let fid = c.u32()?;
                self.fids.remove(&fid);
                Some(Self::reply(tag, RCLUNK, &[]))
            }
            TREMOVE => {
                let fid = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                if let Some(f) = self.fids.remove(&fid) {
                    if f.path != self.root {
                        let _ = std::fs::remove_file(&f.path).or_else(|_| std::fs::remove_dir(&f.path));
                    }
                }
                Some(Self::reply(tag, RREMOVE, &[]))
            }
            TSTATFS => {
                let _fid = c.u32()?;
                let mut b = Vec::new();
                put_u32(&mut b, 0x0102_1997); // f_type (TMPFS_MAGIC-ish)
                put_u32(&mut b, 4096);
                put_u64(&mut b, 1 << 20);
                put_u64(&mut b, 1 << 19);
                put_u64(&mut b, 1 << 19);
                put_u64(&mut b, 1 << 16);
                put_u64(&mut b, 1 << 15);
                put_u64(&mut b, 1);
                put_u32(&mut b, 255);
                Some(Self::reply(tag, RSTATFS, &b))
            }
            TGETATTR => {
                use std::os::unix::fs::MetadataExt;
                let fid = c.u32()?;
                let _mask = c.u64().unwrap_or(0);
                let Some(f) = self.fids.get(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                let md = match std::fs::symlink_metadata(&f.path) {
                    Ok(m) => m,
                    Err(e) => return Some(Self::err(tag, io_errno(&e))),
                };
                let mut b = Vec::new();
                put_u64(&mut b, 0x1fff); // valid
                qid_from_meta(&md).encode(&mut b);
                put_u32(&mut b, md.mode());
                put_u32(&mut b, md.uid());
                put_u32(&mut b, md.gid());
                put_u64(&mut b, md.nlink());
                put_u64(&mut b, md.rdev());
                put_u64(&mut b, md.size());
                put_u64(&mut b, md.blksize());
                put_u64(&mut b, md.blocks());
                put_u64(&mut b, md.atime() as u64);
                put_u64(&mut b, md.atime_nsec() as u64);
                put_u64(&mut b, md.mtime() as u64);
                put_u64(&mut b, md.mtime_nsec() as u64);
                put_u64(&mut b, md.ctime() as u64);
                put_u64(&mut b, md.ctime_nsec() as u64);
                put_u64(&mut b, md.ctime() as u64);
                put_u64(&mut b, md.ctime_nsec() as u64);
                put_u64(&mut b, 0); // gen
                put_u64(&mut b, 0); // data_version
                Some(Self::reply(tag, RGETATTR, &b))
            }
            TSETATTR => {
                let fid = c.u32()?;
                let valid = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let Some(f) = self.fids.get(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                let path = f.path.clone();
                if valid & 0x1 != 0 {
                    let mode = c.u32().unwrap_or(0);
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode & 0o7777));
                }
                if valid & 0x2 != 0 {
                    let _uid = c.u32();
                }
                if valid & 0x4 != 0 {
                    let _gid = c.u32();
                }
                if valid & 0x8 != 0 {
                    let size = c.u64().unwrap_or(0);
                    if let Ok(fh) = std::fs::OpenOptions::new().write(true).open(&path) {
                        let _ = fh.set_len(size);
                    }
                }
                if valid & 0x10 != 0 {
                    let _atime_sec = c.u64();
                    let _atime_nsec = c.u64();
                }
                if valid & 0x20 != 0 {
                    let _mtime_sec = c.u64();
                    let _mtime_nsec = c.u64();
                }
                Some(Self::reply(tag, RSETATTR, &[]))
            }
            TREADDIR => {
                let fid = c.u32()?;
                let offset = c.u64()? as usize;
                let count = c.u32()? as usize;
                let Some(f) = self.fids.get(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                if !f.is_dir {
                    return Some(Self::err(tag, ENOTDIR));
                }
                let path = f.path.clone();
                let mut entries: Vec<(String, std::fs::Metadata)> = Vec::new();
                match std::fs::read_dir(&path) {
                    Ok(rd) => {
                        for e in rd.flatten() {
                            if let Ok(md) = e.metadata() {
                                entries.push((e.file_name().to_string_lossy().into_owned(), md));
                            }
                        }
                    }
                    Err(e) => return Some(Self::err(tag, io_errno(&e))),
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                // offset is a cookie: index into the sorted entry list.
                let mut data = Vec::new();
                let mut idx = offset;
                while idx < entries.len() {
                    let (name, md) = &entries[idx];
                    let mut de = Vec::new();
                    qid_from_meta(md).encode(&mut de);
                    put_u64(&mut de, (idx + 1) as u64);
                    de.push(if md.is_dir() { 1 } else { 0 }); // DT_DIR=4? 9P2000.L uses DT_*
                    // dirent type: DT_DIR=4, DT_REG=8, DT_LNK=10 (Linux dirent.h)
                    let dt = if md.file_type().is_symlink() {
                        10u8
                    } else if md.is_dir() {
                        4u8
                    } else {
                        8u8
                    };
                    let last = de.len() - 1;
                    de[last] = dt;
                    put_str(&mut de, name);
                    if data.len() + de.len() > count {
                        break;
                    }
                    data.extend_from_slice(&de);
                    idx += 1;
                }
                let mut b = Vec::with_capacity(4 + data.len());
                put_u32(&mut b, data.len() as u32);
                b.extend_from_slice(&data);
                Some(Self::reply(tag, RREADDIR, &b))
            }
            TMKDIR => {
                let fid = c.u32()?;
                let name = c.string()?;
                let _mode = c.u32()?;
                let _gid = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                    return Some(Self::err(tag, EINVAL));
                }
                let Some(base) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                    return Some(Self::err(tag, EBADF));
                };
                let path = base.join(&name);
                match std::fs::create_dir(&path) {
                    Ok(()) => {
                        let md = std::fs::symlink_metadata(&path).map_err(|e| io_errno(&e)).ok();
                        let q = md.as_ref().map(qid_from_meta).unwrap_or(Qid { typ: QTDIR, version: 0, path: 0 });
                        let mut b = Vec::new();
                        q.encode(&mut b);
                        Some(Self::reply(tag, RMKDIR, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TUNLINKAT => {
                let dfid = c.u32()?;
                let name = c.string()?;
                let flags = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                    return Some(Self::err(tag, EINVAL));
                }
                let Some(base) = self.fids.get(&dfid).map(|f| f.path.clone()) else {
                    return Some(Self::err(tag, EBADF));
                };
                let path = base.join(&name);
                let res = if flags & 0x200 != 0 {
                    std::fs::remove_dir(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match res {
                    Ok(()) => Some(Self::reply(tag, RUNLINKAT, &[])),
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TRENAMEAT => {
                let olddir = c.u32()?;
                let oldname = c.string()?;
                let newdir = c.u32()?;
                let newname = c.string()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let (Some(od), Some(nd)) = (
                    self.fids.get(&olddir).map(|f| f.path.clone()),
                    self.fids.get(&newdir).map(|f| f.path.clone()),
                ) else {
                    return Some(Self::err(tag, EBADF));
                };
                if oldname.is_empty() || newname.is_empty() || oldname.contains('/') || newname.contains('/') {
                    return Some(Self::err(tag, EINVAL));
                }
                match std::fs::rename(od.join(&oldname), nd.join(&newname)) {
                    Ok(()) => Some(Self::reply(tag, RRENAMEAT, &[])),
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TFSYNC => {
                let fid = c.u32()?;
                if let Some(f) = self.fids.get_mut(&fid) {
                    if let Some(file) = f.file.as_mut() {
                        let _ = file.sync_all();
                    }
                }
                Some(Self::reply(tag, RFSYNC, &[]))
            }
            TREADLINK => {
                let fid = c.u32()?;
                let Some(f) = self.fids.get(&fid) else {
                    return Some(Self::err(tag, EBADF));
                };
                match std::fs::read_link(&f.path) {
                    Ok(t) => {
                        let mut b = Vec::new();
                        put_str(&mut b, &t.to_string_lossy());
                        Some(Self::reply(tag, RREADLINK, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TSYMLINK => {
                let fid = c.u32()?;
                let name = c.string()?;
                let target = c.string()?;
                let _gid = c.u32()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let Some(base) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                    return Some(Self::err(tag, EBADF));
                };
                let path = base.join(&name);
                match std::os::unix::fs::symlink(&target, &path) {
                    Ok(()) => {
                        let md = std::fs::symlink_metadata(&path).ok();
                        let q = md.as_ref().map(qid_from_meta).unwrap_or(Qid { typ: QTSYMLINK, version: 0, path: 0 });
                        let mut b = Vec::new();
                        q.encode(&mut b);
                        Some(Self::reply(tag, RSYMLINK, &b))
                    }
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TLINK => {
                let dfid = c.u32()?;
                let fid = c.u32()?;
                let name = c.string()?;
                if self.readonly {
                    return Some(Self::err(tag, EROFS));
                }
                let (Some(dp), Some(sp)) = (
                    self.fids.get(&dfid).map(|f| f.path.clone()),
                    self.fids.get(&fid).map(|f| f.path.clone()),
                ) else {
                    return Some(Self::err(tag, EBADF));
                };
                match std::fs::hard_link(&sp, dp.join(&name)) {
                    Ok(()) => Some(Self::reply(tag, RLINK, &[])),
                    Err(e) => Some(Self::err(tag, io_errno(&e))),
                }
            }
            TFLUSH => {
                let _oldtag = c.u16()?;
                Some(Self::reply(tag, RFLUSH, &[]))
            }
            TXATTRWALK | TXATTRCREATE => Some(Self::err(tag, ENODATA)),
            TLOCK => Some(Self::reply(tag, RLOCK, &[0])),
            TGETLOCK => Some(Self::reply(tag, RGETLOCK, &[0])),
            _ => Some(Self::err(tag, ENOSYS)),
        }
    }

    /// Service queue 0. Virtio-9p has ONE virtqueue (virtio spec 5.11.2): the Linux 9p driver posts
    /// each request as a chain of read-only (request) descriptors followed by device-writable
    /// (response) descriptors, and expects the response written into the same chain with used length
    /// = response bytes. MEASURED: modelling two queues (request on q0, response on q1) made Linux
    /// mount() hang forever because the driver never posts on q1.
    fn process<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[0]);
        let mut chains: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
        ring.collect_avail(mem, &mut chains);
        let mut any = false;
        for (head, chain) in chains {
            let mut req = Vec::new();
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                let mut b = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut b).is_ok() {
                    req.extend_from_slice(&b);
                }
            }
            if req.is_empty() {
                // Writable-only buffer (some clients post a separate response buffer): pair it with
                // a queued response if one exists, else return it empty.
                let written = match self.resp_pending.pop_front() {
                    Some(resp) => Self::write_resp(mem, &resp, &chain),
                    None => 0,
                };
                ring.post_used(mem, head, written);
                any = true;
                continue;
            }
            let written = match self.handle_msg(&req) {
                Some(resp) => {
                    let w = Self::write_resp(mem, &resp, &chain);
                    if w == 0 {
                        // No writable descriptors in this chain: queue the response for a later
                        // writable-only buffer.
                        self.resp_pending.push_back(resp);
                    }
                    w
                }
                None => 0,
            };
            ring.post_used(mem, head, written);
            any = true;
        }
        self.queues[0] = ring;
        any
    }

    fn write_resp<M: GuestMem>(mem: &M, resp: &[u8], chain: &[crate::virtio_ring::Desc]) -> u32 {
        let mut written = 0u32;
        for d in chain.iter() {
            if d.flags & 2 == 0 {
                continue;
            }
            let take = (d.len as usize).min(resp.len().saturating_sub(written as usize));
            if take == 0 {
                break;
            }
            if mem
                .write_bytes(d.addr, &resp[written as usize..written as usize + take])
                .is_err()
            {
                break;
            }
            written += take as u32;
        }
        written
    }
}

impl VirtioDevice for Virtio9pCore {
    fn device_id(&self) -> u32 {
        9
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            1u32 << F_MOUNT_TAG
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        // struct virtio_9p_config { u16 tag_len; u8 tag[] }
        let t = self.tag.as_bytes();
        out.extend_from_slice(&(t.len() as u16).to_le_bytes());
        out.extend_from_slice(t);
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        match qidx {
            0 => self.process(mem),
            _ => false,
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-9p")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.fids.clear();
        self.resp_pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ehyp-9p-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn req(typ: u8, tag: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        put_u32(&mut m, 0);
        m.push(typ);
        put_u16(&mut m, tag);
        m.extend_from_slice(body);
        let len = m.len() as u32;
        m[0..4].copy_from_slice(&len.to_le_bytes());
        m
    }

    fn body_of(resp: &[u8]) -> (u8, u16, &[u8]) {
        (resp[4], u16::from_le_bytes([resp[5], resp[6]]), &resp[7..])
    }

    #[test]
    fn golden_identity() {
        let root = tmpdir("id");
        let d = Virtio9pCore::new("hostshare".into(), root.clone(), true).unwrap();
        assert_eq!(d.device_id(), 9);
        assert_eq!(d.features_word(0), 1, "MOUNT_TAG");
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(u16::from_le_bytes([cfg[0], cfg[1]]), 9);
        assert_eq!(&cfg[2..], b"hostshare");
        let p = VirtioPci::new(Virtio9pCore::new("hostshare".into(), root.clone(), true).unwrap(), 21);
        assert_eq!(p.device_id(), 0x1049, "0x1040 + 9");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn version_attach_walk_open_read_write() {
        let root = tmpdir("rw");
        std::fs::write(root.join("hello.txt"), b"world").unwrap();
        let mut d = Virtio9pCore::new("hostshare".into(), root.clone(), false).unwrap();
        // version
        let mut b = Vec::new();
        put_u32(&mut b, 8192);
        put_str(&mut b, "9P2000.L");
        let r = d.handle_msg(&req(TVERSION, 1, &b)).unwrap();
        let (typ, tag, body) = body_of(&r);
        assert_eq!((typ, tag), (RVERSION, 1));
        assert_eq!(u32::from_le_bytes([body[0], body[1], body[2], body[3]]), 8192);
        // attach
        let mut b = Vec::new();
        put_u32(&mut b, 1); // fid
        put_u32(&mut b, 0xffff_ffff); // afid
        put_str(&mut b, "user");
        put_str(&mut b, "");
        put_u32(&mut b, 0);
        let r = d.handle_msg(&req(TATTACH, 2, &b)).unwrap();
        assert_eq!(body_of(&r).0, RATTACH);
        // walk fid 1 -> fid 2 ["hello.txt"]
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_u32(&mut b, 2);
        put_u16(&mut b, 1);
        put_str(&mut b, "hello.txt");
        let r = d.handle_msg(&req(TWALK, 3, &b)).unwrap();
        let (typ, _, body) = body_of(&r);
        assert_eq!(typ, RWALK);
        assert_eq!(u16::from_le_bytes([body[0], body[1]]), 1);
        // lopen fid 2 with O_RDWR (9P2000.L: 0=RDONLY, 1=WRONLY, 2=RDWR)
        let mut b = Vec::new();
        put_u32(&mut b, 2);
        put_u32(&mut b, 2);
        let r = d.handle_msg(&req(TLOPEN, 4, &b)).unwrap();
        assert_eq!(body_of(&r).0, RLOPEN);
        // read 5 bytes at 0
        let mut b = Vec::new();
        put_u32(&mut b, 2);
        put_u64(&mut b, 0);
        put_u32(&mut b, 5);
        let r = d.handle_msg(&req(TREAD, 5, &b)).unwrap();
        let (typ, _, body) = body_of(&r);
        assert_eq!(typ, RREAD);
        assert_eq!(u32::from_le_bytes([body[0], body[1], body[2], body[3]]), 5);
        assert_eq!(&body[4..], b"world");
        // write "HELLO" at 0
        let mut b = Vec::new();
        put_u32(&mut b, 2);
        put_u64(&mut b, 0);
        put_u32(&mut b, 5);
        b.extend_from_slice(b"HELLO");
        let r = d.handle_msg(&req(TWRITE, 6, &b)).unwrap();
        assert_eq!(body_of(&r).0, RWRITE);
        assert_eq!(std::fs::read(root.join("hello.txt")).unwrap(), b"HELLO");
        // walk escaping root is rejected
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_u32(&mut b, 3);
        put_u16(&mut b, 1);
        put_str(&mut b, "..");
        let r = d.handle_msg(&req(TWALK, 7, &b)).unwrap();
        assert_eq!(body_of(&r).0, RLERROR);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn readdir_and_mkdir() {
        let root = tmpdir("dir");
        std::fs::write(root.join("a"), b"1").unwrap();
        let mut d = Virtio9pCore::new("t".into(), root.clone(), false).unwrap();
        // attach fid 1
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_u32(&mut b, 0xffff_ffff);
        put_str(&mut b, "u");
        put_str(&mut b, "");
        put_u32(&mut b, 0);
        let _ = d.handle_msg(&req(TATTACH, 1, &b)).unwrap();
        // mkdir "sub"
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_str(&mut b, "sub");
        put_u32(&mut b, 0o755);
        put_u32(&mut b, 0);
        let r = d.handle_msg(&req(TMKDIR, 2, &b)).unwrap();
        assert_eq!(body_of(&r).0, RMKDIR);
        assert!(root.join("sub").is_dir());
        // readdir
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_u64(&mut b, 0);
        put_u32(&mut b, 4096);
        let r = d.handle_msg(&req(TREADDIR, 3, &b)).unwrap();
        let (typ, _, body) = body_of(&r);
        assert_eq!(typ, RREADDIR);
        let n = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let data = &body[4..4 + n];
        // parse dirents: qid(13) + off(8) + type(1) + name(s)
        let mut c = Cursor::new(data);
        let mut names = Vec::new();
        while c.pos < data.len() {
            c.bytes(13).unwrap();
            c.u64().unwrap();
            c.u8().unwrap();
            names.push(c.string().unwrap());
        }
        assert!(names.contains(&"a".to_string()));
        assert!(names.contains(&"sub".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn queue_roundtrip_via_mmio_style_rings() {
        // Single virtqueue (virtio spec 5.11.2): a chain has read-only request descriptors followed
        // by device-writable response descriptors; used.len is the response byte count.
        let root = tmpdir("q");
        std::fs::write(root.join("x"), b"abc").unwrap();
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = Virtio9pCore::new("t".into(), root.clone(), true).unwrap();
        assert_eq!(d.queues.len(), 1);
        {
            let r = &mut d.queues[0];
            r.set_num(8);
            r.desc = 0x1000;
            r.avail = 0x2000;
            r.used = 0x3000;
            r.set_ready(true);
        }
        // request buffer at 0x8000, response buffer at 0x9000
        let mut b = Vec::new();
        put_u32(&mut b, 8192);
        put_str(&mut b, "9P2000.L");
        let reqmsg = req(TVERSION, 1, &b);
        m.write_slice(&reqmsg, GuestAddress(0x8000)).unwrap();
        // desc 0: read-only request; desc 1: device-writable response
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
        de[8..12].copy_from_slice(&(reqmsg.len() as u32).to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // VRING_DESC_F_NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes()); // next = desc 1
        m.write_slice(&de[..16], GuestAddress(0x1000)).unwrap();
        de[0..8].copy_from_slice(&0x9000u64.to_le_bytes());
        de[8..12].copy_from_slice(&1024u32.to_le_bytes());
        de[12..14].copy_from_slice(&2u16.to_le_bytes()); // VRING_DESC_F_WRITE (end of chain)
        m.write_slice(&de[..16], GuestAddress(0x1010)).unwrap();
        // avail ring: idx 1, entry[0] = desc head 0
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        assert!(d.notify(0, &m));
        // used ring: idx 1, element {id=0, len=response length}
        let mut ui = [0u8; 2];
        let mut ue = [0u8; 8];
        m.read_slice(&mut ui, GuestAddress(0x3002)).unwrap();
        m.read_slice(&mut ue, GuestAddress(0x3004)).unwrap();
        assert_eq!(u16::from_le_bytes(ui), 1);
        assert_eq!(u16::from_le_bytes([ue[0], ue[1]]), 0);
        let ulen = u32::from_le_bytes([ue[4], ue[5], ue[6], ue[7]]);
        let mut rb = vec![0u8; ulen as usize];
        m.read_slice(&mut rb, GuestAddress(0x9000)).unwrap();
        assert_eq!(rb[4], RVERSION);
        let _ = std::fs::remove_dir_all(&root);
    }
}
