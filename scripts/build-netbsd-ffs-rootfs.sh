#!/bin/sh
# Build a NetBSD FFS (UFS1) root filesystem that NetBSD mounts and runs init from under easy-hypervisor.
#
# WHERE THE USERLAND COMES FROM: NetBSD publishes RELEASE SETS (base.tar.xz, etc.tar.xz) rather than a
# container image; the sets ARE a complete userland (they include /sbin/init and /bin/sh). We unpack
# base+etc and makefs them into a UFS1 image NetBSD mounts. NetBSD's own MICROVM kernel expects the
# virtio-mmio transports announced via the `virtio_mmio.device=` kernel parameter (no ACPI/PCI in that
# config), and the console on `com` - see the qemu line printed at the end.
#
# WHY UFS1: Debian's `makefs` writes UFS1 (superblock magic 0x011954 at SBLOCK_UFS1 0x2000 = byte
# 8192+0x55c), which NetBSD's FFS mounts. This is what reaches `=== NETBSD-UP ===` (init -> /etc/rc ->
# shell) on the easyos VMM. Same makefs path as scripts/build-freebsd-ufs1-rootfs.sh.
#
#   usage: sh build-netbsd-ffs-rootfs.sh <work-dir> [version]
# Requires: curl, tar with xz, makefs (Debian package `makefs`), ~1 GiB free.
set -eu
WORK="${1:?work dir}"; VER="${2:-11.1}"
BASE="$WORK/nb-base.tar.xz"; ETC="$WORK/nb-etc.tar.xz"; ROOT="$WORK/nbroot"; IMG="$WORK/nb-ffs.raw"
MIRROR="${NETBSD_MIRROR:-https://ftp.netbsd.org/pub/NetBSD}"
mkdir -p "$ROOT"
[ -f "$BASE" ] || curl -fsSL -o "$BASE" "$MIRROR/NetBSD-$VER/amd64/binary/sets/base.tar.xz"
[ -f "$ETC" ]  || curl -fsSL -o "$ETC"  "$MIRROR/NetBSD-$VER/amd64/binary/sets/etc.tar.xz"
tar -xJf "$BASE" -C "$ROOT"
tar -xJf "$ETC"  -C "$ROOT"
# Drop bulky, non-essential trees so the image fits a small virtio-blk backing region. /sbin /bin /lib
# (which hold init, sh and their libraries) are kept.
rm -rf "$ROOT/usr" "$ROOT/rescue" "$ROOT/libdata" 2>/dev/null || true
# Boot wiring: mount the root from the virtio-blk device `ld0`, then run a shell as init. This is a
# minimal hand-written rc (the sets' rc would try to start services we do not have under the VMM).
cat > "$ROOT/etc/fstab" <<FSTAB
/dev/ld0a / ffs rw 1 1
kernfs /kern kernfs rw
ptyfs /dev/pts ptyfs rw
procfs /proc procfs rw
FSTAB
cat > "$ROOT/etc/rc.conf" <<RCCONF
rc_configured=YES
hostname="easy-hypervisor-netbsd"
RCCONF
cat > "$ROOT/etc/rc" <<'RC'
#!/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
mount -a -t nonfs 2>/dev/null
echo "=== NETBSD-UP ==="
echo "NB-SH:$(ls -la /bin/sh)"
echo "NB-ARITH:$((6*7))"
echo "=== NETBSD-DONE ==="
exec /bin/sh -i
RC
chmod +x "$ROOT/etc/rc"
rm -f "$IMG"
# UFS1 (NetBSD's FFS). -N points makefs at the set's master.passwd for uid/gid names.
makefs -t ffs -o version=1 -s 60m -N "$ROOT/etc" "$IMG" "$ROOT"
echo "built $IMG (UFS1/FFS). Boot under easy-hypervisor (NetBSD PVH) with cmdline:"
echo "  root=ld0a console=com rw -z virtio_mmio.device=512@0xF0000000:11"
