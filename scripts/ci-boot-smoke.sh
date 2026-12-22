#!/bin/bash
# ci-boot-smoke.sh — self-contained KVM boot regression for CI.
#
# Builds a tiny busybox initramfs, boots it as a `microvm` guest under easy-hypervisor with the given
# bzImage kernel (no disk), and asserts the guest reached userspace and printed EHYP_SMOKE_OK on the
# serial console. Exit 0 = the guest booted; non-zero = it did not.
#
# Why this guest: it is a few-MB kernel + ~1 MB initramfs, so it fits a fresh GitHub-hosted runner's
# ~14 GB disk and boots in seconds — unlike the 100+ GB distro images the manual 7-OS sweep uses.
# It still exercises the real boot path end to end: memory map, vCPU run loop, in-kernel irqchip,
# PIO 8250 serial, virtio-mmio probe, and the neutral device dispatch.
#
# Usage: ci-boot-smoke.sh <bzImage>
#   EHYP_BIN overrides the binary path (default: target/x86_64-unknown-linux-musl/release/ehyp).
set -eu

KERNEL="${1:?usage: ci-boot-smoke.sh <bzImage>}"
[ -f "$KERNEL" ] || { echo "kernel not found: $KERNEL" >&2; exit 2; }

EHYP="${EHYP_BIN:-target/x86_64-unknown-linux-musl/release/ehyp}"
[ -x "$EHYP" ] || { echo "ehyp binary not found/executable: $EHYP" >&2; exit 2; }

WORK="$(mktemp -d /tmp/ehyp-smoke-XXXXXX)"
echo "workdir: $WORK"
# Keep the workdir on failure so CI can upload serial.log/run.out; clean it only on success.
cleanup_ok=0
trap '[ "$cleanup_ok" = 1 ] && rm -rf "$WORK"' EXIT

# --- tiny initramfs: print a marker to the serial console, then power off ---
R="$WORK/root"
mkdir -p "$R"/{bin,dev,proc,sys,tmp}
BUSYBOX="$(command -v busybox || command -v busybox-static || true)"
[ -n "$BUSYBOX" ] || { echo "busybox not found (install busybox-static)" >&2; exit 2; }
cp "$BUSYBOX" "$R/bin/busybox"
for l in sh mount poweroff echo cat sleep; do ln -sf busybox "$R/bin/$l"; done
mknod -m 600 "$R/dev/console" c 5 1 2>/dev/null || true
mknod -m 666 "$R/dev/null" c 1 3 2>/dev/null || true
cat > "$R/init" <<'INIT'
#!/bin/sh
mount -t proc none /proc 2>/dev/null || true
mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_SMOKE_OK" > /dev/console
echo "EHYP_SMOKE_OK" > /dev/kmsg 2>/dev/null || true
sleep 1
poweroff -f
INIT
chmod +x "$R/init"
( cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$WORK/initrd.cpio.gz" )

# Optional sandbox variant (EHYP_SANDBOX=1): boot the same microvm with `[sandbox] strict = true`
# so CI exercises the Landlock + no_new_privs + seccomp boundary on a real KVM boot.
SANDBOX_TOML=""
if [ "${EHYP_SANDBOX:-}" = "1" ]; then
  SANDBOX_TOML='
[sandbox]
strict = true'
fi
# Optional split-irqchip variant (EHYP_SPLIT_IRQCHIP=1): boot with userspace IOAPIC0/PIT/PIC
# (KVM_CAP_SPLIT_IRQCHIP) instead of the in-kernel irqchip, so the split boot path (serial PIO,
# LAPIC timer route, virtio-mmio GSI >= 24 via IOAPIC2) is covered too.
IRQCHIP="kernel"
if [ "${EHYP_SPLIT_IRQCHIP:-}" = "1" ]; then
  IRQCHIP="split"
fi
cat > "$WORK/run.toml" <<EOF
machine = "microvm"
memory_mib = 256
vcpus = 1
mptable = true
pit = true
irqchip = "$IRQCHIP"
work_dir = "$WORK/work"
serial_log = "$WORK/serial.log"
kernel = "$KERNEL"
initrd = "$WORK/initrd.cpio.gz"
cmdline = "console=ttyS0 quiet"$SANDBOX_TOML
EOF
mkdir -p "$WORK/work"

# Boot with a hard timeout; `run` exits when the guest powers off (or we kill it).
timeout 60 "$EHYP" run --config "$WORK/run.toml" >"$WORK/run.out" 2>&1 || true

if tr -d '\000' < "$WORK/serial.log" 2>/dev/null | grep -q "EHYP_SMOKE_OK"; then
  echo "SMOKE PASS: guest booted and printed EHYP_SMOKE_OK"
  echo "serial_bytes=$(wc -c < "$WORK/serial.log")"
  cleanup_ok=1
  exit 0
fi

echo "SMOKE FAIL: marker not found in serial" >&2
echo "--- serial tail ---" >&2
tr -d '\000' < "$WORK/serial.log" 2>/dev/null | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -30 >&2 || true
echo "--- run.out tail ---" >&2
tail -30 "$WORK/run.out" >&2 || true
echo "artifacts kept in: $WORK" >&2
exit 1
