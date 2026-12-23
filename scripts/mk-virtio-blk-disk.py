#!/usr/bin/env python3
"""Create a small raw disk image for the virtio-blk smoke test.

Usage: mk-virtio-blk-disk.py <out.img> [size_mib]

The image has a 16-byte marker at byte 0 (in sector 0). The smoke guest init reads the
first sector with `dd if=/dev/vda bs=16 count=1` and asserts the marker; that exercises the
virtio-blk config read (capacity), queue setup, request/response ring and IRQ path without
needing a filesystem or external tools on the Windows runner. 16 MiB keeps the GHCR-free
workflow fast (the overlay copy on Windows is a sparse/dense 16 MiB copy).
"""
import sys


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    size_mib = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    marker = b"WHPX_VIRTIO_BLK_OK"  # 18 bytes, first sector
    with open(out, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)
        f.seek(0)
        f.write(marker)
    print(f"wrote {out}: {size_mib} MiB raw disk, marker={marker!r}")


if __name__ == "__main__":
    main()
