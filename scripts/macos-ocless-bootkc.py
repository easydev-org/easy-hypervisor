#!/usr/bin/env python3
"""Build the OpenCore-less macOS ESP with evcore.kext prelinked into the BootKC.

No OpenCore is involved: xnu-loader.efi (loader/macos-xnu) boots a stock macOS 14 kernel
collection, and the guest driver evcore.kext is linked into that BootKernelExtensions.kc by
kc-builder (PureDarwin kc-tools, vendored in scripts/macos-kc). This is the route that makes
EVRP over evio-channel work on macOS without a KDK / kmutil / OpenCore Kernel/Add.

What it does:
  1. extract-macos-boot.py (from easyvm-macos) reads the disk's APFS Preboot and writes
     BootKernelExtensions.kc, arv_root_hash, arv_manifest, boot-args.txt, volumes.json
  2. kc-builder -kernel <stock BootKC> -kext <evcore.kext> -o <new BootKC>
  3. mk-macos-ocless-esp.py puts xnu-loader.efi + the new BootKC + arv/boot-args on a bare ESP

The evcore.kext must be the evcore-only (EVCORE_NO_GPU) build: the stock BootKC has no
IOGraphicsFamily, so the GPU personality would leave unresolved IOFramebuffer symbols.

Usage:
  scripts/macos-ocless-bootkc.py <disk.raw> <boot.img> <xnu-loader.efi> <evcore.kext> <out-esp.img>
Env:
  EXTRACT_SCRIPT  path to easyvm-macos scripts/extract-macos-boot.py
                  (default: scripts/extract-macos-boot.py next to this repo's parent)
  PYTHONPATH      directory holding the libfsapfs wheel if needed
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent


def run(argv, **kw):
    print("+", " ".join(str(a) for a in argv), flush=True)
    subprocess.run([str(a) for a in argv], check=True, **kw)


def find_extract_script() -> pathlib.Path:
    env = os.environ.get("EXTRACT_SCRIPT")
    if env:
        return pathlib.Path(env)
    for cand in (
        REPO.parent / "easyvm-macos" / "scripts" / "extract-macos-boot.py",
        REPO / "scripts" / "extract-macos-boot.py",
    ):
        if cand.is_file():
            return cand
    raise SystemExit("extract-macos-boot.py not found; set EXTRACT_SCRIPT")


def main() -> int:
    if len(sys.argv) != 6:
        sys.stderr.write(__doc__)
        return 2
    disk, boot_img, loader, kext, out_esp = (pathlib.Path(a) for a in sys.argv[1:])
    for p in (disk, boot_img, loader):
        if not p.is_file():
            raise SystemExit(f"missing {p}")
    if not (kext / "Contents" / "Info.plist").is_file():
        raise SystemExit(f"{kext} is not a .kext bundle")

    extract = find_extract_script()
    with tempfile.TemporaryDirectory(prefix="ehyp-ocless-") as td:
        td = pathlib.Path(td)
        ext = td / "extracted"
        run([sys.executable, extract, disk, "--out", ext])

        # kc-builder is built from the vendored kc-tools sources (pure C, cmake).
        kcbuild = td / "kc-build"
        kcbuild.mkdir()
        run(["cmake", HERE / "macos-kc"], cwd=kcbuild, stdout=subprocess.DEVNULL)
        run(["make", "-j4", "kc-builder"], cwd=kcbuild, stdout=subprocess.DEVNULL)
        kc_builder = kcbuild / "kc-builder"

        stock = ext / "BootKernelExtensions.kc"
        merged = td / "BootKernelExtensions.kc"
        run([kc_builder, "-kernel", stock, "-kext", kext, "-o", merged])
        # sanity: the new kext must be in the stock __PRELINK_INFO dictionary
        if b"org.easydev.driver.evcore" not in merged.read_bytes():
            raise SystemExit("kc-builder output does not mention evcore")
        shutil.copyfile(merged, stock)

        run([sys.executable, HERE / "mk-macos-ocless-esp.py", boot_img, loader, ext, out_esp])
    print(f"OpenCore-less ESP with prelinked evcore: {out_esp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
