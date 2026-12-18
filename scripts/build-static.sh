#!/bin/sh
# build-static.sh — produce a single, fully static, self-contained easy-hypervisor binary.
#
# THE POINT: easy-hypervisor links only against the OS it runs on. Built against musl instead of glibc, the
# result is a `static-pie` ELF with NO shared-library dependencies (no libc.so.6, no libgcc_s, no
# dynamic loader), so it runs on any Linux kernel with /dev/kvm — the same file on Debian, Arch,
# Alpine, a minimal container, etc. Nothing to apt-get, no libc version to match.
#
# WHAT IT IS NOT: it is not dependency-free in the "no kernel features" sense. It needs:
#   /dev/kvm        (KVM; hardware virtualization) — required to boot anything
#   /dev/net/tun    (only if [network].up = true — a real TAP)
#   CAP_NET_ADMIN   (only for the TAP / the deploy scripts)
# None of those are shared libraries; they are kernel interfaces checked at runtime with a clear error.
#
# USAGE:  scripts/build-static.sh
# OUT:    dist/ehyp            (statically linked, stripped)
#
# Requires the musl target once:  rustup target add x86_64-unknown-linux-musl
set -eu
cd "$(dirname "$0")/.."

TARGET=x86_64-unknown-linux-musl
rustup target list --installed | grep -qx "$TARGET" || {
    echo "installing rust target $TARGET ..." >&2
    rustup target add "$TARGET"
}

cargo build --release --target "$TARGET"

mkdir -p dist
cp "target/$TARGET/release/ehyp" dist/ehyp
chmod +x dist/ehyp

# Prove it: a static binary must report "statically linked" with no NEEDED entries.
echo "--- dist/ehyp ---"
command -v file >/dev/null 2>&1 && file dist/ehyp || true
if command -v readelf >/dev/null 2>&1; then
    if readelf -d dist/ehyp 2>/dev/null | grep -q NEEDED; then
        echo "ERROR: still has shared-library deps:" >&2
        readelf -d dist/ehyp | grep NEEDED >&2
        exit 1
    fi
    echo "no shared-library dependencies (fully static)"
fi
ls -lh dist/ehyp
