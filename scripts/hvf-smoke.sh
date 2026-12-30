#!/bin/bash
# Run one HVF boot smoke: start ehyp with the given config, poll the serial log for the expected
# regex, print the logs on failure, kill the VM. Exits non-zero unless the marker appeared and the
# matching FAIL marker did not.
#
# Usage: hvf-smoke.sh <config.toml> <workdir> <marker-regex> [bad-marker-regex] [timeout-sec]
set -uo pipefail

CFG="${1:?usage: hvf-smoke.sh <config> <workdir> <marker> [bad-marker] [timeout]}"
WD="${2:?workdir}"
MARKER="${3:?marker}"
BAD="${4:-}"
TIMEOUT="${5:-120}"

EHYP="${EHYP_BIN:-target/release/ehyp}"
SERIAL="$WD/serial.log"
OUT="$WD/run.out"
ERR="$WD/run.err"
rm -f "$SERIAL" "$OUT" "$ERR"

# Run ehyp in its own session with stdin/stdout/stderr fully redirected: if the vCPU thread
# wedges inside a Hypervisor.framework call, SIGKILL cannot be delivered and the process would
# otherwise keep the CI step's output pipe open forever (the step never completes, even though
# this script exits).
rm -f "$WD/ehyp.pid"
if command -v setsid >/dev/null 2>&1; then
  setsid "$EHYP" run --config "$CFG" >"$OUT" 2>"$ERR" </dev/null &
  PID=$!
else
  "$EHYP" run --config "$CFG" >"$OUT" 2>"$ERR" </dev/null &
  PID=$!
fi
deadline=$(( $(date +%s) + TIMEOUT ))
found=0
bad=0
n=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  n=$((n + 1))
  if [ $((n % 25)) = 0 ]; then
    echo "[smoke $(date -u +%H:%M:%S)] waiting... serial=$([ -f "$SERIAL" ] && wc -c < "$SERIAL" || echo none) err=$([ -f "$ERR" ] && wc -l < "$ERR" || echo none)"
  fi
  if [ -f "$SERIAL" ]; then
    # Bound the bytes read: the guest keeps appending to serial.log (a panic loop can grow it
    # forever), and a plain `grep file` reads to EOF -> never returns -> the polling loop never
    # reaches its deadline check (observed: the CI step hung 50+ minutes and the runner lost
    # communication). `head -c` gives grep a bounded, finite input.
    if [ -n "$BAD" ] && head -c 2000000 "$SERIAL" | LC_ALL=C grep -aqE -- "$BAD"; then
      bad=1
      break
    fi
    if head -c 2000000 "$SERIAL" | LC_ALL=C grep -aqE -- "$MARKER"; then
      found=1
      break
    fi
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    break
  fi
  sleep 0.4
done
if kill -0 "$PID" 2>/dev/null; then
  kill -9 "$PID" 2>/dev/null || true
  # Best effort: kill the whole process group / session too.
  kill -9 -"$PID" 2>/dev/null || true
fi
# Do not `wait` on the process: if a vCPU thread is wedged inside a kernel Hypervisor.framework
# call, SIGKILL may not take effect promptly, and a background wait would keep this step's stdout
# pipe open (hanging the CI step). The smoke result is decided by the serial marker.
sleep 0.5

echo "--- run.out (tail) ---"
tail -60 "$OUT" 2>/dev/null || true
echo "--- run.err (tail) ---"
tail -60 "$ERR" 2>/dev/null || true
echo "--- serial (filtered, tail) ---"
if [ -f "$SERIAL" ]; then
  head -c 2000000 "$SERIAL" | tr -d '\000' | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -60 || true
else
  echo "(no serial.log)"
fi
if [ "$bad" = 1 ]; then
  echo "HVF SMOKE FAIL: bad marker matched ($BAD)" >&2
  exit 1
fi
if [ "$found" != 1 ]; then
  echo "HVF SMOKE FAIL: marker not seen ($MARKER)" >&2
  exit 1
fi
echo "HVF SMOKE PASS: $MARKER"
