#!/usr/bin/env python3
"""Build the ESP for an OpenCore-less macOS boot (xnu-loader, Shape A).

Takes the OpenCore firmware `boot.img` (used only as a FAT32 ESP container), the built
`xnu-loader.efi`, and a directory produced by easyvm-macos `scripts/extract-macos-boot.py`
(BootKernelExtensions.kc, arv_root_hash, arv_manifest, boot-args.txt), and writes an ESP image with:

    /EFI/BOOT/BOOTX64.EFI   xnu-loader.efi
    /EFI/BOOT/kernel        BootKernelExtensions.kc
    /EFI/BOOT/arv_root_hash OS.dmg.root_hash
    /EFI/BOOT/arv_manifest  OS.dmg.root_hash.x86legacyap.im4m
    /EFI/BOOT/boot-args.txt root-snapshot-name=... boot-uuid=... apfs-preboot-uuid=...

The OpenCore files stay on the image (harmless: BOOTX64.EFI is replaced); the guest never runs them.
Requires mtools (mtype/mcopy).

Usage:
  scripts/mk-macos-ocless-esp.py <boot.img> <xnu-loader.efi> <extracted-dir> <out-esp.img>
"""
from __future__ import annotations

import os
import pathlib
import shutil
import struct
import subprocess
import sys

SECTOR = 512
ESP_TYPE = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
FILES = ["BootKernelExtensions.kc", "arv_root_hash", "arv_manifest", "boot-args.txt"]
# name on the ESP -> name in the extracted dir
DEST = {
    "BootKernelExtensions.kc": "kernel",
    "arv_root_hash": "arv_root_hash",
    "arv_manifest": "arv_manifest",
    "boot-args.txt": "boot-args.txt",
}


def find_esp(img: pathlib.Path) -> int:
    with img.open("rb") as f:
        f.seek(SECTOR)
        hdr = f.read(92)
        sig, _rev, _hsz, _crc, _res, _cur, _bak, _first, _last, _guid, pe_lba, npe, psz, _pcrc = (
            struct.unpack("<8sIIIIQQQQ16sQIII", hdr)
        )
        if sig != b"EFI PART":
            raise SystemExit(f"{img}: no GPT header")
        f.seek(pe_lba * SECTOR)
        for _ in range(npe):
            e = f.read(psz)
            if len(e) < 128 or e[:16] == b"\0" * 16:
                continue
            if e[:16] == ESP_TYPE:
                first, _last = struct.unpack("<QQ", e[32:48])
                return first * SECTOR
    raise SystemExit(f"{img}: no EFI System Partition in the GPT")


def run(argv: list[str]) -> None:
    import subprocess

    out = subprocess.run(argv, capture_output=True)
    if out.returncode != 0:
        sys.stderr.write(out.stderr.decode(errors="replace"))
        raise SystemExit(f"command failed: {' '.join(argv)}")


def main() -> int:
    if len(sys.argv) != 5:
        sys.stderr.write(__doc__)
        return 2
    boot_img = pathlib.Path(sys.argv[1])
    loader = pathlib.Path(sys.argv[2])
    extracted = pathlib.Path(sys.argv[3])
    out = pathlib.Path(sys.argv[4])
    for p in (boot_img, loader):
        if not p.is_file():
            raise SystemExit(f"missing {p}")
    for name in FILES:
        if not (extracted / name).is_file():
            raise SystemExit(f"missing {extracted / name} (run extract-macos-boot.py first)")

    shutil.copyfile(boot_img, out)
    off = find_esp(out)
    esp = f"{out}@@{off}"

    run(["mcopy", "-o", "-i", esp, str(loader), "::/EFI/BOOT/BOOTX64.EFI"])
    for src, dst in DEST.items():
        run(["mcopy", "-o", "-i", esp, str(extracted / src), f"::/EFI/BOOT/{dst}"])

    listing = subprocess.run(["mdir", "-i", esp, "::/EFI/BOOT"], capture_output=True, text=True).stdout
    # mdir prints 8.3 names with a space ("BOOTX64  EFI"); fold both spellings to one token.
    low = listing.lower().replace("bootx64  efi", "bootx64.efi")
    for want in ("bootx64.efi", "kernel", "arv_root_hash", "arv_manifest", "boot-args.txt"):
        if want not in low:
            raise SystemExit(f"after copy ::/EFI/BOOT has no {want}:\n{listing}")
    print(f"ESP {out}: BOOTX64.EFI <- {loader.name} ({loader.stat().st_size} B)")
    print(f"  kernel <- {extracted / 'BootKernelExtensions.kc'} ({(extracted / 'BootKernelExtensions.kc').stat().st_size} B)")
    print(f"  arv_root_hash / arv_manifest / boot-args.txt copied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
