#!/usr/bin/env python3
"""Extract the guest kernel (bzImage) and initrd from the bench disk's ESP.

Cloud Hypervisor boots kernel/initramfs directly (no OVMF), so the CH comparison needs the same
vmlinuz + initrd the ESP carries. The bench disk is a 200 MiB raw image whose ESP starts at 1 MiB
(GPT partition 1) holding /boot/vmlinuz-linux-fileos and /boot/initrd.cpio.gz. mtools (mcopy) is
the primary path in CI; this script is the fallback: it scans for gzip'd newc cpio archives,
picks the one carrying the bench init (NATIVE_BENCH_DONE), writes the exact compressed bytes as
initrd.cpio.gz and slices the bzImage (its "HdrS" header precedes the initrd in the image).

Usage: extract_esp.py <disk.raw> <out_dir>
"""
import pathlib
import sys
import zlib


def scan_candidates(d, base, limit=256):
    """Yield (pos, gzip_len, decompressed) for gzip streams that are newc cpio archives."""
    pos = base
    n = 0
    while n < limit:
        pos = d.find(b"\x1f\x8b\x08", pos)
        if pos < 0 or pos > len(d) - 16:
            break
        n += 1
        try:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = bytearray()
            cur = pos
            end = min(len(d), pos + 64 * 1024 * 1024)
            while cur < end and not dec.eof:
                out += dec.decompress(d[cur:min(end, cur + (1 << 20))])
                cur += 1 << 20
            out += dec.flush()
            buf = bytes(out)
        except Exception:
            pos += 3
            continue
        if buf.startswith(b"070701"):
            consumed = cur - pos - len(dec.unused_data) if dec.eof else (cur - pos)
            yield pos, consumed, buf
        pos += 3


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    disk, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    d = disk.read_bytes()
    base = 1 << 20
    picked = None
    for pos, glen, buf in scan_candidates(d, base):
        if b"NATIVE_BENCH_DONE" in buf and b"NATIVE_BENCH_START" in buf:
            picked = (pos, glen, buf)
    if not picked:
        sys.exit("bench initrd (gzip'd newc cpio with NATIVE_BENCH_DONE) not found in disk image")
    pos, glen, buf = picked
    (out / "initrd.cpio.gz").write_bytes(d[pos:pos + glen])
    j = d.rfind(b"HdrS", base, pos)
    if j < 0:
        sys.exit("bzImage HdrS signature not found before the initrd")
    start = j - 0x202
    (out / "vmlinuz").write_bytes(d[start:pos])
    print(f"extracted vmlinuz={pos - start} bytes initrd={glen} bytes -> {out}")


if __name__ == "__main__":
    main()
