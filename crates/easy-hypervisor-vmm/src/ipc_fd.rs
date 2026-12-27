//! Minimal fd-passing helpers (SCM_RIGHTS) for the device-process isolation boundary (P5).
//!
//! Used to hand the virtio-blk backend process its disk fd, guest-kick eventfd, completion eventfd
//! and the guest-RAM memfd regions over a `SOCK_SEQPACKET` socketpair. Datagram boundaries are
//! preserved so each message is one complete control record plus its ancillary fds.

use std::io;
use std::os::unix::io::RawFd;

/// Send one datagram `payload` with `fds` attached via SCM_RIGHTS. The receiver gets duplicates;
/// the caller keeps ownership of its own fds.
pub fn send_fds(fd: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg = [0u8; 256];
    // SAFETY: msghdr/iovec/cmsg buffers are valid for the duration of sendmsg.
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        if !fds.is_empty() {
            let nfds = fds.len().min(32);
            let space = libc::CMSG_SPACE((nfds * 4) as u32) as usize;
            if space > cmsg.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "too many fds"));
            }
            m.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
            m.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&m);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN((nfds * 4) as u32) as _;
            let d = libc::CMSG_DATA(c);
            for (i, f) in fds.iter().take(nfds).enumerate() {
                std::ptr::copy_nonoverlapping(f as *const RawFd as *const u8, d.add(i * 4), 4);
            }
        }
        let n = libc::sendmsg(fd, &m, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Receive one datagram from `fd` into `buf`; returns `(n, fds)` where `fds` are newly received
/// descriptors (owned by the caller). `n == 0` means peer closed.
pub fn recv_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<RawFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg = [0u8; 512];
    let mut fds = Vec::new();
    // SAFETY: msghdr/iovec/cmsg buffers are valid for the duration of recvmsg.
    let n = unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
        m.msg_controllen = cmsg.len() as _;
        let n = libc::recvmsg(fd, &mut m, 0);
        if n >= 0 {
            let mut c = libc::CMSG_FIRSTHDR(&m);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c);
                    let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                        / std::mem::size_of::<RawFd>();
                    for i in 0..count {
                        let mut f = 0i32;
                        std::ptr::copy_nonoverlapping(data.add(i * 4), &mut f as *mut i32 as *mut u8, 4);
                        fds.push(f);
                    }
                }
                c = libc::CMSG_NXTHDR(&m, c);
            }
        }
        n
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((n as usize, fds))
}

/// Create a `SOCK_SEQPACKET` socketpair; returns `(parent_fd, child_fd)` both O_CLOEXEC.
pub fn seqpacket_pair() -> io::Result<(RawFd, RawFd)> {
    let mut sv = [0i32; 2];
    // SAFETY: sv is a valid 2-element array; socketpair fills it on success.
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_SEQPACKET;
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, sv.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    for fd in sv {
        // SAFETY: fd is a fresh socket; set close-on-exec like Linux SOCK_CLOEXEC.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    Ok((sv[0], sv[1]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn seqpacket_passes_fds_and_payload() {
        let (a, b) = seqpacket_pair().unwrap();
        let f = std::fs::File::open("/dev/null").unwrap();
        let fd = f.as_raw_fd();
        send_fds(a, b"hello", &[fd]).unwrap();
        let mut buf = [0u8; 16];
        let (n, fds) = recv_fds(b, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(fds.len(), 1);
        // Received fd refers to the same file / is usable.
        let mut s = [0u8; 1];
        let r = unsafe { libc::read(fds[0], s.as_mut_ptr() as *mut libc::c_void, 1) };
        assert_eq!(r, 0, "dup of /dev/null reads EOF");
        for fd in fds {
            unsafe { libc::close(fd) };
        }
        unsafe { libc::close(a); libc::close(b) };
    }

    #[test]
    fn payload_without_fds_roundtrips() {
        let (a, b) = seqpacket_pair().unwrap();
        send_fds(a, b"\x01\x02\x03", &[]).unwrap();
        let mut buf = [0u8; 8];
        let (n, fds) = recv_fds(b, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x01\x02\x03");
        assert!(fds.is_empty());
        unsafe { libc::close(a); libc::close(b) };
    }
}
