#!/bin/bash
# HVF snapshot + cross-process restore smoke (mirrors the WHPX snapshot step in whpx-boot.yml).
# Starts a guest that prints EHYP_SNAP_OK once and then EHYP_TICK <n> every second; snapshots it
# over the EHYP-IPC/1 tcp control socket, kills the process, restores from the snapshot in a NEW
# process, and asserts the tick counter continued past the pre-snapshot value without re-printing
# the cold-boot marker.
#
# Usage: hvf-snapshot.sh <config.toml> <workdir>
set -uo pipefail

CFG="${1:?usage: hvf-snapshot.sh <config> <workdir>}"
WD="${2:?workdir}"
EHYP="${EHYP_BIN:-target/release/ehyp}"
SERIAL="$WD/serial.log"
SNAP="$WD/snap.bin"

last_tick() {
  [ -f "$SERIAL" ] || { echo 0; return; }
  tr -d '\000' <"$SERIAL" | sed -n 's/.*EHYP_TICK \([0-9][0-9]*\).*/\1/p' | tail -1 | grep -E '^[0-9]+$' || echo 0
}

# Pick a free loopback TCP port.
PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
EP="tcp:127.0.0.1:$PORT"
echo "control endpoint: $EP"

rm -f "$SERIAL" "$SNAP" "$WD/run1.out" "$WD/run1.err" "$WD/run2.out" "$WD/run2.err"
"$EHYP" run --config "$CFG" --ctrl-sock "$EP" >"$WD/run1.out" 2>"$WD/run1.err" &
P1=$!

ok1=0
deadline=$(( $(date +%s) + 180 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if [ -f "$SERIAL" ] && LC_ALL=C grep -aq "EHYP_TICK 3" "$SERIAL"; then
    ok1=1
    break
  fi
  if ! kill -0 "$P1" 2>/dev/null; then
    break
  fi
  sleep 0.4
done

pass=0
if [ "$ok1" != 1 ]; then
  echo "SNAP FAIL: guest never reached EHYP_TICK 3"
else
  PRE=$(last_tick)
  echo "guest up, pre-snapshot tick=$PRE"
  if python3 scripts/ehyp-ipc.py "$EP" "{\"command\":\"snapshot\",\"path\":\"$SNAP\"}" 60 >"$WD/snap.reply" 2>&1 && [ -f "$SNAP" ]; then
    echo "snapshot written: $(wc -c <"$SNAP") bytes"
    kill -9 "$P1" 2>/dev/null || true
    wait "$P1" 2>/dev/null || true
    sleep 0.3
    rm -f "$SERIAL"
    "$EHYP" run --config "$CFG" --restore "$SNAP" >"$WD/run2.out" 2>"$WD/run2.err" &
    P2=$!
    ok2=0
    deadline=$(( $(date +%s) + 90 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
      if [ -f "$SERIAL" ] && LC_ALL=C grep -aq "EHYP_TICK " "$SERIAL"; then
        POST=$(last_tick)
        if [ "$POST" -gt "$PRE" ]; then
          ok2=1
          break
        fi
      fi
      if ! kill -0 "$P2" 2>/dev/null; then
        break
      fi
      sleep 0.4
    done
    POST=$(last_tick)
    kill -9 "$P2" 2>/dev/null || true
    wait "$P2" 2>/dev/null || true
    txt2=""
    [ -f "$SERIAL" ] && txt2=$(tr -d '\000' <"$SERIAL")
    if [ "$ok2" != 1 ]; then
      echo "SNAP FAIL: restored guest did not continue ticking (pre=$PRE post=$POST)"
    elif echo "$txt2" | LC_ALL=C grep -aq "EHYP_SNAP_OK"; then
      echo "SNAP FAIL: EHYP_SNAP_OK re-appeared after restore (cold boot, not restored)"
    else
      pass=1
      echo "HVF SNAPSHOT RESTORE PASS: tick $PRE -> $POST, no cold-boot marker"
    fi
  else
    echo "SNAP FAIL: snapshot request failed"
    cat "$WD/snap.reply" 2>/dev/null || true
  fi
fi
if kill -0 "$P1" 2>/dev/null; then
  kill -9 "$P1" 2>/dev/null || true
  wait "$P1" 2>/dev/null || true
fi

echo "--- run1.out (tail) ---"
tail -40 "$WD/run1.out" 2>/dev/null || true
echo "--- run1.err (tail) ---"
tail -40 "$WD/run1.err" 2>/dev/null || true
echo "--- run2.out (tail) ---"
tail -40 "$WD/run2.out" 2>/dev/null || true
echo "--- run2.err (tail) ---"
tail -40 "$WD/run2.err" 2>/dev/null || true
echo "--- serial (filtered, tail) ---"
if [ -f "$SERIAL" ]; then
  tr -d '\000' <"$SERIAL" | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -40 || true
fi
[ "$pass" = 1 ] || exit 1
