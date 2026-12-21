#!/bin/bash
# ci-hot-restart.sh — KVM regression for `supervise` hot restart (snapshot -> respawn -> restore).
#
# Boots a tiny microvm (busybox initramfs) under `ehyp supervise`, waits until the guest is up
# (EHYP_HOT_OK on serial), asks the supervisor to `restart` (it snapshots RAM+vCPU+devices, kills
# the child, respawns with `--restore`), then asserts:
#   1. the restart reply reports hot:true (snapshot succeeded),
#   2. the new child reaches the guest again (serial shows EHYP_HOT_OK after restore),
#   3. no double fault / triple fault appeared in the serial log,
#   4. the guest uptime / boot counter continues (restored state, not a cold boot) when the guest
#      writes a boot counter to /tmp (persisted in the snapshot RAM).
#
# Usage: ci-hot-restart.sh <bzImage>
#   EHYP_BIN overrides the binary path (default: dist/ehyp or target/.../ehyp).
set -eu

KERNEL="${1:?usage: ci-hot-restart.sh <bzImage>}"
[ -f "$KERNEL" ] || { echo "kernel not found: $KERNEL" >&2; exit 2; }

if [ -z "${EHYP_BIN:-}" ]; then
  for c in dist/ehyp target/x86_64-unknown-linux-musl/release/ehyp target/release/ehyp; do
    if [ -x "$c" ]; then EHYP_BIN="$c"; break; fi
  done
fi
[ -n "${EHYP_BIN:-}" ] && [ -x "$EHYP_BIN" ] || { echo "ehyp binary not found" >&2; exit 2; }
EHYP="$EHYP_BIN"

WORK="$(mktemp -d /tmp/ehyp-hot-XXXXXX)"
echo "hot-restart workdir: $WORK"
cleanup_ok=0
trap '[ "$cleanup_ok" = 1 ] && rm -rf "$WORK"' EXIT

R="$WORK/root"
mkdir -p "$R"/{bin,dev,proc,sys,tmp}
BUSYBOX="$(command -v busybox || command -v busybox-static || true)"
[ -n "$BUSYBOX" ] || { echo "busybox not found (install busybox-static)" >&2; exit 2; }
cp "$BUSYBOX" "$R/bin/busybox"
for l in sh mount echo cat sleep; do ln -sf busybox "$R/bin/$l"; done
mknod -m 600 "$R/dev/console" c 5 1 2>/dev/null || true
mknod -m 666 "$R/dev/null" c 1 3 2>/dev/null || true
cat > "$R/init" <<'INIT'
#!/bin/sh
mount -t proc none /proc 2>/dev/null || true
mount -t sysfs none /sys 2>/dev/null || true
# Boot counter kept in guest RAM: a cold boot starts at 1, a snapshot restore continues from the
# pre-restart value (the value was captured in the snapshot RAM).
n=0
[ -f /tmp/boots ] && n=$(cat /tmp/boots 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > /tmp/boots
echo "EHYP_HOT_OK boots=$n" > /dev/console
# Stay alive so the supervisor can snapshot while the guest is idle.
while true; do sleep 1; done
INIT
chmod +x "$R/init"
( cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$WORK/initrd.cpio.gz" )

mkdir -p "$WORK/work"
cat > "$WORK/run.toml" <<EOF
machine = "microvm"
memory_mib = 256
vcpus = 1
mptable = true
pit = true
irqchip = "kernel"
work_dir = "$WORK/work"
serial_log = "$WORK/serial.log"
kernel = "$KERNEL"
initrd = "$WORK/initrd.cpio.gz"
cmdline = "console=ttyS0 quiet"
EOF

SOCK="$WORK/work/supervise.sock"
"$EHYP" supervise --config "$WORK/run.toml" --sock "$SOCK" >"$WORK/sup.out" 2>&1 &
SUP_PID=$!
cleanup() {
  kill -9 "$SUP_PID" 2>/dev/null || true
  pkill -9 -f "$WORK/run.toml" 2>/dev/null || true
}
trap 'cleanup; [ "$cleanup_ok" = 1 ] && rm -rf "$WORK"' EXIT

ipc() {
  python3 - "$SOCK" "$1" <<'PY'
import json, socket, sys
sock, cmd = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect(sock)
body = json.dumps({"command": cmd}).encode()
s.sendall(("EHYP-IPC/1 1 %s %d\n" % (cmd, len(body))).encode() + body)
buf = b""
while b"\n" not in buf:
    d = s.recv(65536)
    if not d:
        break
    buf += d
hdr, rest = buf.split(b"\n", 1)
n = int(hdr.split()[-1])
while len(rest) < n:
    rest += s.recv(65536)
s.close()
sys.stdout.write(rest[:n].decode())
PY
}

wait_boots() {
  # Wait until serial contains "EHYP_HOT_OK boots=$1" (or any match if $1 empty).
  local want="${1:-}" i
  for i in $(seq 1 100); do
    if [ -f "$WORK/serial.log" ]; then
      local txt
      txt="$(tr -d '\000' < "$WORK/serial.log" 2>/dev/null || true)"
      if [ -n "$want" ]; then
        echo "$txt" | grep -q "EHYP_HOT_OK boots=$want" && return 0
      else
        echo "$txt" | grep -q "EHYP_HOT_OK" && return 0
      fi
    fi
    sleep 0.2
  done
  return 1
}

if ! wait_boots 1; then
  echo "HOT FAIL: guest never reached EHYP_HOT_OK boots=1" >&2
  tr -d '\000' < "$WORK/serial.log" 2>/dev/null | tail -20 >&2 || true
  tail -30 "$WORK/sup.out" >&2 || true
  exit 1
fi
echo "  guest up (boot 1)"

# Ask for a hot restart; expect {"ok":true,...,"hot":true}.
REPLY="$(ipc restart || true)"
echo "  restart reply: ${REPLY:0:160}"
echo "$REPLY" | grep -q '"hot":true' || { echo "HOT FAIL: restart was not hot: $REPLY" >&2; exit 1; }

# After restore the guest continues from snapshot state: boots becomes 2 (the init script runs from
# the restored RIP right where it was, or re-runs and reads the snapshot /tmp/boots = 1 -> 2).
if ! wait_boots 2; then
  echo "HOT FAIL: restored guest did not continue (boots=2 not seen)" >&2
  tr -d '\000' < "$WORK/serial.log" 2>/dev/null | tail -30 >&2 || true
  tail -40 "$WORK/sup.out" >&2 || true
  exit 1
fi
if tr -d '\000' < "$WORK/serial.log" 2>/dev/null | grep -qiE "double fault|triple fault|exc_double_fault"; then
  echo "HOT FAIL: guest faulted after restore" >&2
  tr -d '\000' < "$WORK/serial.log" 2>/dev/null | tail -30 >&2 || true
  exit 1
fi
echo "  HOT RESTART PASS: guest restored and continued (boots=2), no faults"
cleanup_ok=1
exit 0
