#!/usr/bin/env python3
"""Build a tiny static busybox initramfs (newc cpio, gzip) for microvm smoke tests.

Usage: mk-busybox-initrd.py <busybox-binary> <out.cpio.gz>

The guest init prints EHYP_SMOKE_OK on /dev/console, reports `uname -a` (proving the guest
reached POSIX userspace with syscalls, mmap, execve, etc.), and powers off via ACPI S5.
Used by .github/workflows/whpx-boot.yml (no disk: the Alpine initramfs is a disk-boot
initramfs whose nlplug-findfs waits for boot media).
"""
import gzip
import os
import stat
import sys


def cpio_entry(name, data, mode, ino, rdevmajor=0, rdevminor=0):
    namez = name.encode() + b"\0"
    hdr = b"070701"
    hdr += b"%08x" % ino
    hdr += b"%08x" % mode
    hdr += b"%08x" % 0  # uid
    hdr += b"%08x" % 0  # gid
    hdr += b"%08x" % 1  # nlink
    hdr += b"%08x" % 0  # mtime
    hdr += b"%08x" % len(data)
    hdr += b"%08x" % 0
    hdr += b"%08x" % 0
    hdr += b"%08x" % rdevmajor
    hdr += b"%08x" % rdevminor
    hdr += b"%08x" % len(namez)
    hdr += b"%08x" % 0
    out = hdr + namez
    out += b"\0" * ((4 - (len(out) % 4)) % 4)
    out += data
    out += b"\0" * ((4 - (len(data) % 4)) % 4)
    return out


INIT = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_SMOKE_OK" > /dev/console
echo "EHYP_SMOKE_OK" > /dev/kmsg 2>/dev/null || true
echo "WHPX guest userspace: $(/bin/busybox uname -a)" > /dev/console
/bin/busybox poweroff -f
"""


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    busybox, outfile = sys.argv[1], sys.argv[2]
    with open(busybox, "rb") as f:
        bb = f.read()
    blob = b""
    ino = 1
    blob += cpio_entry(".", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("bin", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("dev", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("bin/busybox", bb, stat.S_IFREG | 0o755, ino); ino += 1
    # /init is a #!/bin/sh script: the kernel resolves the interpreter in the initramfs, so
    # /bin/sh (and the applets the script calls) must exist before init runs.
    for applet in ("sh", "mount", "poweroff", "echo", "cat", "uname", "ln"):
        blob += cpio_entry(
            f"bin/{applet}", b"/bin/busybox", stat.S_IFLNK | 0o777, ino
        ); ino += 1
    blob += cpio_entry("init", INIT, stat.S_IFREG | 0o755, ino); ino += 1
    blob += cpio_entry("dev/console", b"", stat.S_IFCHR | 0o600, ino, 5, 1); ino += 1
    blob += cpio_entry("dev/null", b"", stat.S_IFCHR | 0o666, ino, 1, 3); ino += 1
    blob += cpio_entry("TRAILER!!!", b"", 0, 0)
    with gzip.open(outfile, "wb", compresslevel=9) as g:
        g.write(blob)
    print("initrd bytes:", os.path.getsize(outfile))


if __name__ == "__main__":
    main()
