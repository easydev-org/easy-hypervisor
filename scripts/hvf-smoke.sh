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

"$EHYP" run --config "$CFG" >"$OUT" 2>"$ERR" &
PID=$!
deadline=$(( $(date +%s) + TIMEOUT ))
found=0
bad=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  if [ -f "$SERIAL" ]; then
    if [ -n "$BAD" ] && LC_ALL=C grep -aqE "$BAD" "$SERIAL"; then
      bad=1
      break
    fi
    if LC_ALL=C grep -aqE "$MARKER" "$SERIAL"; then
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
fi
# Do not block forever on `wait`: if a vCPU thread is wedged inside a kernel
# Hypervisor.framework call, SIGKILL may not take effect promptly. Wait briefly, then move on
# (the smoke result is already decided by the serial marker).
for _ in 1 2 3 4 5; do
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.4
done
wait "$PID" 2>/dev/null || true &

echo "--- run.out (tail) ---"
tail -60 "$OUT" 2>/dev/null || true
echo "--- run.err (tail) ---"
tail -60 "$ERR" 2>/dev/null || true
echo "--- serial (filtered, tail) ---"
if [ -f "$SERIAL" ]; then
  tr -d '\000' <"$SERIAL" | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -60 || true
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
