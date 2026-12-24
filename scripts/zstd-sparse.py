#!/usr/bin/env python3
"""Decompress a .zst stream to a sparse raw disk image (stdlib only).

Usage: zstd-sparse.py <zstd-exe> <in.zst> <out.raw>

Why not `zstd -d --sparse`? The zstd CLI's Windows build never calls
FSCTL_SET_SPARSE on the output file (the macro exists in platform.h but is
unused), so its sparse seeks still allocate zeros: decompressing one of the
64 GiB published OS disks on a Windows runner would try to write a dense
64 GiB file. This helper marks the output sparse first (Windows:
DeviceIoControl(FSCTL_SET_SPARSE); Unix: seeking+writing already creates
holes on ext4/xfs) and writes only the non-zero 4 KiB blocks of the decoded
stream, so the result's allocated size stays close to the image's real data.

The script streams `zstd -d -c` stdout in 1 MiB chunks (bounded memory) and
scans each chunk in 4 KiB blocks; a fully-zero chunk is skipped by seeking.
"""
import ctypes
import os
import subprocess
import sys

FSCTL_SET_SPARSE = 0x0009_00C4
BLOCK = 4096
CHUNK = 1 << 20
ZEROS = bytes(BLOCK)


def mark_sparse(f):
    if os.name != "nt":
        return
    import msvcrt
    handle = msvcrt.get_osfhandle(f.fileno())
    out = ctypes.c_uint32(0)
    k32 = ctypes.windll.kernel32
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = ctypes.c_int
    ok = k32.DeviceIoControl(
        handle,
        FSCTL_SET_SPARSE,
        None, 0, None, 0, ctypes.byref(out), None,
    )
    if not ok:
        raise OSError(ctypes.GetLastError(), "FSCTL_SET_SPARSE failed")


ZERO_CHUNK = bytes(CHUNK)


def write_chunk(f, chunk, pending_skip):
    """Write one decoded chunk, skipping all-zero 4 KiB blocks.

    Returns (pending_skip, bytes_written).
    """
    n = len(chunk)
    if n == CHUNK and chunk == ZERO_CHUNK:
        return pending_skip + CHUNK, 0
    if not chunk.strip(b"\x00"):
        return pending_skip + n, 0
    written = 0
    pos = 0
    while pos < n:
        end = min(pos + BLOCK, n)
        block = chunk[pos:end]
        if len(block) == BLOCK and block == ZEROS:
            pending_skip += BLOCK
        else:
            if pending_skip:
                f.seek(pending_skip, os.SEEK_CUR)
                pending_skip = 0
            f.write(block)
            written += len(block)
        pos = end
    return pending_skip, written


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    zstd, src, dst = sys.argv[1:4]
    proc = subprocess.Popen([zstd, "-d", "-c", "-q", src], stdout=subprocess.PIPE)
    total = 0
    written = 0
    pending_skip = 0
    try:
        with open(dst, "wb") as f:
            mark_sparse(f)
            while True:
                chunk = proc.stdout.read(CHUNK)
                if not chunk:
                    break
                pending_skip, w = write_chunk(f, chunk, pending_skip)
                total += len(chunk)
                written += w
            f.truncate(total)
    finally:
        rc = proc.wait()
    if rc != 0:
        sys.exit(f"zstd exited with {rc}")
    print(f"zstd-sparse: {src} -> {dst}: size={total} bytes, data_written={written} bytes")


if __name__ == "__main__":
    main()
