#!/bin/bash
# ci-soak.sh — concurrency + abnormal-termination soak for CI (KVM).
#
# Boots several microvm guests in parallel (each with its own workdir / serial log), asserts every
# one reaches userspace (EHYP_SMOKE_OK), then exercises abnormal termination (SIGKILL a running VM
# mid-boot and verify no stray processes or corrupt state) and rejects a malformed config loudly.
#
# Usage: ci-soak.sh <bzImage> [parallel]
#   EHYP_BIN overrides the binary path (default: dist/ehyp or target/.../ehyp).
set -eu

KERNEL="${1:?usage: ci-soak.sh <bzImage> [parallel]}"
N="${2:-4}"
[ -f "$KERNEL" ] || { echo "kernel not found: $KERNEL" >&2; exit 2; }

if [ -z "${EHYP_BIN:-}" ]; then
  for c in dist/ehyp target/x86_64-unknown-linux-musl/release/ehyp target/release/ehyp; do
    if [ -x "$c" ]; then EHYP_BIN="$c"; break; fi
  done
fi
[ -n "${EHYP_BIN:-}" ] && [ -x "$EHYP_BIN" ] || { echo "ehyp binary not found" >&2; exit 2; }
EHYP="$EHYP_BIN"

WORK="$(mktemp -d /tmp/ehyp-soak-XXXXXX)"
echo "soak workdir: $WORK"
cleanup_ok=0
trap '[ "$cleanup_ok" = 1 ] && rm -rf "$WORK"' EXIT

# --- shared tiny initramfs (or prebuilt via EHYP_INITRD / EHYP_SLOW_INITRD) ---
if [ -n "${EHYP_INITRD:-}" ]; then
  [ -f "$EHYP_INITRD" ] || { echo "EHYP_INITRD not found: $EHYP_INITRD" >&2; exit 2; }
  cp "$EHYP_INITRD" "$WORK/initrd.cpio.gz"
else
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
sleep 1
poweroff -f
INIT
  chmod +x "$R/init"
  ( cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$WORK/initrd.cpio.gz" )
fi

mkcfg() {
  local i="$1" dir="$2"
  mkdir -p "$dir/work"
  cat > "$dir/run.toml" <<EOF
machine = "microvm"
memory_mib = 128
vcpus = 1
mptable = true
pit = true
irqchip = "kernel"
work_dir = "$dir/work"
serial_log = "$dir/serial.log"
kernel = "$KERNEL"
initrd = "$WORK/initrd.cpio.gz"
cmdline = "console=ttyS0 quiet"
EOF
}

echo "== phase 1: $N concurrent microvm boots =="
pids=()
for i in $(seq 1 "$N"); do
  d="$WORK/vm$i"
  mkcfg "$i" "$d"
  ( timeout 90 "$EHYP" run --config "$d/run.toml" >"$d/run.out" 2>&1 || true ) &
  pids+=("$!")
done
fail=0
for i in $(seq 1 "$N"); do
  wait "${pids[$((i-1))]}" || true
  d="$WORK/vm$i"
  if tr -d '\000' < "$d/serial.log" 2>/dev/null | grep -q "EHYP_SMOKE_OK"; then
    echo "  vm$i PASS ($(wc -c < "$d/serial.log") bytes)"
  else
    echo "  vm$i FAIL" >&2
    tr -d '\000' < "$d/serial.log" 2>/dev/null | tail -10 >&2 || true
    tail -10 "$d/run.out" >&2 || true
    fail=1
  fi
done
[ "$fail" = 0 ] || { echo "SOAK FAIL: concurrent boot failure" >&2; exit 1; }

echo "== phase 2: abnormal termination (SIGKILL mid-boot) =="
d="$WORK/killvm"
mkcfg kill "$d"
# A slow boot: keep the guest alive in a loop so the kill lands mid-run.
if [ -n "${EHYP_SLOW_INITRD:-}" ]; then
  [ -f "$EHYP_SLOW_INITRD" ] || { echo "EHYP_SLOW_INITRD not found" >&2; exit 2; }
  cp "$EHYP_SLOW_INITRD" "$WORK/initrd-slow.cpio.gz"
else
  cat > "$d/init2" <<'INIT'
#!/bin/sh
echo "EHYP_SMOKE_OK" > /dev/console
sleep 30
INIT
  # Rebuild initrd with the slow init.
  ( cd "$R" && cp "$d/init2" init && chmod +x init && find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$WORK/initrd-slow.cpio.gz" )
fi
sed "s|initrd = .*|initrd = \"$WORK/initrd-slow.cpio.gz\"|" "$d/run.toml" > "$d/run2.toml"
"$EHYP" run --config "$d/run2.toml" >"$d/run2.out" 2>&1 &
vpid=$!
for _ in $(seq 1 50); do
  [ -f "$d/serial.log" ] && tr -d '\000' < "$d/serial.log" 2>/dev/null | grep -q "EHYP_SMOKE_OK" && break
  sleep 0.2
done
if ! { [ -f "$d/serial.log" ] && tr -d '\000' < "$d/serial.log" 2>/dev/null | grep -q "EHYP_SMOKE_OK"; }; then
  echo "SOAK FAIL: slow guest never reached userspace" >&2
  kill -9 "$vpid" 2>/dev/null || true
  exit 1
fi
kill -9 "$vpid" 2>/dev/null || true
wait "$vpid" 2>/dev/null || true
sleep 1
if pgrep -f "run2.toml" >/dev/null 2>&1; then
  echo "SOAK FAIL: stray ehyp process after SIGKILL" >&2
  pkill -9 -f "run2.toml" 2>/dev/null || true
  exit 1
fi
echo "  SIGKILL mid-boot: clean (no stray process)"

echo "== phase 3: malformed config is rejected loudly =="
d="$WORK/badcfg"
mkdir -p "$d"
cat > "$d/run.toml" <<EOF
machine = "microvm"
memory_mib = 128
work_dir = "$d/work"
kernel = "$KERNEL"
initrd = "$WORK/initrd.cpio.gz"
[network]
queue_pairs = 99
EOF
if "$EHYP" run --config "$d/run.toml" >"$d/out" 2>&1; then
  echo "SOAK FAIL: malformed config accepted" >&2
  exit 1
fi
grep -qi "queue_pairs" "$d/out" || { echo "SOAK FAIL: expected queue_pairs validation error" >&2; cat "$d/out" >&2; exit 1; }
echo "  malformed config rejected with clear error"

echo "SOAK PASS: $N concurrent boots + SIGKILL + config validation"
cleanup_ok=1
