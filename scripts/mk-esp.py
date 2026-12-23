#!/usr/bin/env python3
"""Build a minimal FAT16 EFI System Partition image for OVMF smoke tests (stdlib only).

Usage: mk-esp.py <out.img> [--size-mib N] [--boot <BOOTX64.EFI>] [--startup <startup.nsh>]
                 [--add 8.3NAME=PATH ...]
       mk-esp.py --read <img> <8.3NAME>
       mk-esp.py --list <img>

With --read, print the contents of the named file in the root directory of the image
(used by the q35/OVMF smoke to check the marker file the UEFI Shell wrote via startup.nsh;
the runner's OVMF build has no serial console, so the guest cannot report over COM1).

The image contains:
  /EFI/BOOT/BOOTX64.EFI   the UEFI application OVMF boots (e.g. the UEFI Shell)
  /startup.nsh            optional startup script run by the UEFI Shell

Why a hand-written FAT16 writer: the Windows CI runner has no mkfs.vfat/mtools, and the
smoke needs a small, deterministic boot disk built from files checked out in the repo.
The writer emits an 8.3-only directory (no LFN entries), which is all OVMF needs.
"""
import struct
import sys

SECTOR = 512


def _dos_name(name):
    """Convert 'BOOTX64.EFI' / 'startup.nsh' to an 11-byte 8.3 name."""
    if "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    base = base.upper()
    ext = ext.upper()
    if len(base) > 8 or len(ext) > 3:
        raise ValueError(f"{name!r} is not an 8.3 name")
    return base.ljust(8).encode() + ext.ljust(3).encode()


def _dirent(name, attr, cluster, size):
    return struct.pack(
        "<11sBBBHHHHHHHL",
        _dos_name(name),
        attr,
        0,
        0,
        0,
        0,
        0,
        (cluster >> 16) & 0xFFFF,
        0,
        0,
        cluster & 0xFFFF,
        size,
    )


class Fat16:
    def __init__(self, size_mib):
        # 512-byte sectors, 4 sectors per cluster (2 KiB), 2 FATs, 512 root entries.
        self.cluster_bytes = 4 * SECTOR
        total_sectors = size_mib * 1024 * 1024 // SECTOR
        self.reserved = 1
        self.num_fats = 2
        root_sectors = 32  # 512 entries * 32 bytes / 512
        data_sectors = total_sectors - self.reserved - self.num_fats * 1 - root_sectors
        # FAT size is fixed point: it depends on the cluster count, which depends on FAT size.
        fat_sectors = 1
        while True:
            clusters = data_sectors // 4
            need = ((clusters + 2) * 2 + SECTOR - 1) // SECTOR
            if need == fat_sectors:
                break
            fat_sectors = need
        data_sectors = total_sectors - self.reserved - self.num_fats * fat_sectors - root_sectors
        self.total_sectors = total_sectors
        self.fat_sectors = fat_sectors
        self.root_sectors = root_sectors
        self.root_start = self.reserved + self.num_fats * fat_sectors
        self.data_start = self.root_start + root_sectors
        self.clusters = data_sectors // 4
        if not (4085 <= self.clusters <= 65525):
            raise ValueError(f"size {size_mib} MiB yields {self.clusters} clusters (not FAT16)")
        self.img = bytearray(total_sectors * SECTOR)
        self.fat = [0] * (self.clusters + 2)
        self.fat[0] = 0xFFF8
        self.fat[1] = 0xFFFF
        self.next_cluster = 2
        self.root = bytearray(root_sectors * SECTOR)
        self.root_entries = 0

    def _write_boot(self):
        bs = bytearray(SECTOR)
        bs[0:3] = b"\xEB\x3C\x90"
        bs[3:11] = b"EHYPESP "
        struct.pack_into("<H", bs, 11, SECTOR)           # bytes/sector
        bs[13] = 4                                        # sectors/cluster
        struct.pack_into("<H", bs, 14, self.reserved)     # reserved sectors
        bs[16] = self.num_fats
        struct.pack_into("<H", bs, 17, 512)               # root entries
        struct.pack_into("<H", bs, 19, self.total_sectors if self.total_sectors < 65536 else 0)
        bs[21] = 0xF8                                     # media descriptor
        struct.pack_into("<H", bs, 22, self.fat_sectors)
        struct.pack_into("<H", bs, 24, 63)                # sectors/track
        struct.pack_into("<H", bs, 26, 255)               # heads
        struct.pack_into("<I", bs, 28, 0)                 # hidden sectors
        struct.pack_into("<I", bs, 32, self.total_sectors if self.total_sectors >= 65536 else 0)
        bs[36] = 0x80                                     # drive number
        bs[38] = 0x29                                     # extended boot signature
        struct.pack_into("<I", bs, 39, 0x12345678)        # volume id
        bs[43:54] = b"EHYP_ESP   "
        bs[54:62] = b"FAT16   "
        bs[510:512] = b"\x55\xAA"
        self.img[0:SECTOR] = bs

    def alloc_chain(self, data):
        n = max(1, (len(data) + self.cluster_bytes - 1) // self.cluster_bytes)
        first = self.next_cluster
        for i in range(n):
            c = self.next_cluster
            self.next_cluster += 1
            if self.next_cluster >= self.clusters + 2:
                raise ValueError("image too small for contents")
            self.fat[c] = c + 1 if i + 1 < n else 0xFFFF
            chunk = data[i * self.cluster_bytes:(i + 1) * self.cluster_bytes]
            off = (self.data_start + (c - 2) * 4) * SECTOR
            self.img[off:off + len(chunk)] = chunk
        return first

    def add_root(self, name, attr, cluster, size):
        if self.root_entries >= 512:
            raise ValueError("root directory full")
        ent = _dirent(name, attr, cluster, size)
        self.root[self.root_entries * 32:(self.root_entries + 1) * 32] = ent
        self.root_entries += 1

    def add_subdir(self, parent_entries, name):
        """Create a subdirectory with . and .. entries; returns its entry list."""
        cluster = self.alloc_chain(b"\x00" * self.cluster_bytes)
        entries = [
            (".", 0x10, cluster, 0, None),
            ("..", 0x10, 0, 0, None),
        ]
        parent_entries.append((name, 0x10, cluster, 0, entries))
        return entries

    def add_file(self, entries, name, data):
        cluster = self.alloc_chain(data)
        entries.append((name, 0x20, cluster, len(data), None))

    def finalize(self, tree):
        """tree: list of (name, kind, data, children). Write directories then FATs."""
        def write_dir(entries, cluster):
            # Serialize directory entries into clusters already allocated for it, then recurse
            # into child directories (each child has its own cluster chain from add_subdir).
            blob = bytearray()
            for name, attr, c, size, _sub in entries:
                blob += _dirent(name, attr, c, size)
            n = (len(blob) + self.cluster_bytes - 1) // self.cluster_bytes
            c = cluster
            for i in range(max(1, n)):
                off = (self.data_start + (c - 2) * 4) * SECTOR
                chunk = blob[i * self.cluster_bytes:(i + 1) * self.cluster_bytes]
                self.img[off:off + len(chunk)] = chunk
                nxt = self.fat[c]
                if nxt in (0, 0xFFFF):
                    break
                c = nxt
            for name, attr, c, size, sub in entries:
                if sub is not None:
                    write_dir(sub, c)
        # tree nodes: dict with name, attr, data, children
        def emit(nodes, parent_entries):
            for nd in nodes:
                if nd.get("children") is not None:
                    sub = self.add_subdir(parent_entries, nd["name"])
                    emit(nd["children"], sub)
                else:
                    self.add_file(parent_entries, nd["name"], nd["data"])
        root_entries = []
        emit(tree, root_entries)
        # Write the root directory entries in order, preserving subdir entry lists.
        blob = bytearray()
        for name, attr, c, size, sub in root_entries:
            blob += _dirent(name, attr, c, size)
            if sub is not None:
                write_dir(sub, c)
        self.root[:len(blob)] = blob
        self.img[self.root_start * SECTOR:(self.root_start + self.root_sectors) * SECTOR] = self.root
        # FATs.
        fat_bytes = bytearray(self.fat_sectors * SECTOR)
        for i, v in enumerate(self.fat):
            struct.pack_into("<H", fat_bytes, i * 2, v)
        for f in range(self.num_fats):
            off = (self.reserved + f * self.fat_sectors) * SECTOR
            self.img[off:off + len(fat_bytes)] = fat_bytes
        self._write_boot()


def _parse_fat16(img):
    bps = struct.unpack_from("<H", img, 11)[0]
    spc = img[13]
    reserved = struct.unpack_from("<H", img, 14)[0]
    nfats = img[16]
    root_entries = struct.unpack_from("<H", img, 17)[0]
    fat_sectors = struct.unpack_from("<H", img, 22)[0]
    root_start = (reserved + nfats * fat_sectors) * bps
    data_start = root_start + root_entries * 32
    fat_off = reserved * bps
    return bps, spc, root_entries, fat_off, root_start, data_start


def read_file(path, name):
    img = open(path, "rb").read()
    bps, spc, root_entries, fat_off, root_start, data_start = _parse_fat16(img)
    want = _dos_name(name)
    for i in range(root_entries):
        off = root_start + i * 32
        if img[off] == 0:
            break
        if img[off] == 0xE5 or img[off + 11] == 0x0F:
            continue
        if img[off:off + 11] != want:
            continue
        hi = struct.unpack_from("<H", img, off + 20)[0]
        lo = struct.unpack_from("<H", img, off + 26)[0]
        cluster = (hi << 16) | lo
        size = struct.unpack_from("<I", img, off + 28)[0]
        out = bytearray()
        while cluster and cluster < 0xFFF8 and len(out) < size:
            off = data_start + (cluster - 2) * spc * bps
            out += img[off:off + spc * bps]
            cluster = struct.unpack_from("<H", img, fat_off + cluster * 2)[0]
        return bytes(out[:size])
    raise FileNotFoundError(f"{name} not found in {path}")


def list_root(path):
    img = open(path, "rb").read()
    bps, spc, root_entries, fat_off, root_start, data_start = _parse_fat16(img)
    out = []
    for i in range(root_entries):
        off = root_start + i * 32
        if img[off] == 0:
            break
        if img[off] == 0xE5 or img[off + 11] == 0x0F:
            continue
        name = img[off:off + 11].decode("latin1")
        hi = struct.unpack_from("<H", img, off + 20)[0]
        lo = struct.unpack_from("<H", img, off + 26)[0]
        size = struct.unpack_from("<I", img, off + 28)[0]
        out.append(f"{name!r} attr={img[off + 11]:#x} cluster={(hi << 16) | lo} size={size}")
    return "\n".join(out)


def build(out_path, size_mib, boot, startup, extra=()):
    fs = Fat16(size_mib)
    boot_data = open(boot, "rb").read()
    efi = [{"name": "BOOT", "children": [{"name": "BOOTX64.EFI", "data": boot_data}]}]
    tree = [{"name": "EFI", "children": efi}]
    if startup:
        tree.append({"name": "STARTUP.NSH", "data": open(startup, "rb").read()})
    for name, path in extra:
        # Root-level extra files (e.g. a Linux EFI-stub kernel + initrd the UEFI Shell runs
        # from startup.nsh). Name must be 8.3 (validated by _dirent in finalize).
        tree.append({"name": name, "data": open(path, "rb").read()})
    fs.finalize(tree)
    with open(out_path, "wb") as f:
        f.write(fs.img)
    print(f"ESP image {out_path}: {len(fs.img)} bytes, BOOTX64.EFI {len(boot_data)} bytes"
          + (f", startup.nsh {len(open(startup, 'rb').read())} bytes" if startup else "")
          + "".join(f", {n} {len(open(path, 'rb').read())} bytes" for n, path in extra))


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    if args[0] == "--list":
        if len(args) != 2:
            sys.exit("usage: mk-esp.py --list <img>")
        print(list_root(args[1]))
        return
    if args[0] == "--read":
        if len(args) != 3:
            sys.exit("usage: mk-esp.py --read <img> <8.3NAME>")
        try:
            data = read_file(args[1], args[2])
        except FileNotFoundError as e:
            sys.exit(str(e))
        sys.stdout.buffer.write(data)
        return
    out = args[0]
    size_mib = 48
    boot = startup = None
    extra = []
    i = 1
    while i < len(args):
        if args[i] == "--size-mib":
            size_mib = int(args[i + 1]); i += 2
        elif args[i] == "--boot":
            boot = args[i + 1]; i += 2
        elif args[i] == "--startup":
            startup = args[i + 1]; i += 2
        elif args[i] == "--add":
            spec = args[i + 1]
            if "=" not in spec:
                sys.exit("--add expects 8.3NAME=PATH")
            name, path = spec.split("=", 1)
            extra.append((name, path)); i += 2
        else:
            sys.exit(f"unknown argument {args[i]!r}")
    if not boot:
        sys.exit("--boot <BOOTX64.EFI> is required")
    build(out, size_mib, boot, startup, extra)


if __name__ == "__main__":
    main()
