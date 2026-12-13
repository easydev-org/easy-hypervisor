#!/bin/bash
# regress-one.sh — boot ONE easyfsmod OS disk under easy-hypervisor and assert it reaches the guest.
#
# Self-hosted KVM runner regression (manual only). The disks and OVMF live on the runner at
# /disks/fileos and /disks (provisioned per the 7-OS sweep). The disk is opened with overlay=true by
# its toml, so the SOURCE image is never written; we md5 it before/after to PROVE that (UNCHANGED_OK).
#
# Usage: regress-one.sh <os>            e.g. linux, freebsd, netbsd, openbsd, dragonfly, illumos, solaris
#   Env: EHYP_BIN (default /usr/local/bin/ehyp), FILEOS_DIR (default /disks/fileos),
#        REGRESS_TIMEOUT (default 150s), AGENT_PORT (default 47590)
#
# Verdict: exit 0 iff the guest connected (agent /exec uname) OR (for OSes without the agent on the
# serial console) reached a login/prompt marker in the serial log; AND the source disk md5 is unchanged.
set -u
OS="${1:?usage: regress-one.sh <os>}"
FILEOS_DIR="${FILEOS_DIR:-/disks/fileos}"
EHYP="${EHYP_BIN:-/usr/local/bin/ehyp}"
TMO="${REGRESS_TIMEOUT:-150}"
AGENT_PORT="${AGENT_PORT:-47590}"
TOML="$FILEOS_DIR/s7-${OS}.toml"
SER="$(awk -F'"' '/^serial_log/{print $2; exit}' "$TOML" 2>/dev/null)"
RAW="$(awk '/\[\[disks\]\]/{f=1} f&&/path/{gsub(/.*= *"/,"");gsub(/".*/,"");print;exit}' "$TOML" 2>/dev/null)"
SRV="$(mktemp /tmp/regress-${OS}-srv.XXXXXX.log)"

[ -x "$EHYP" ] || { echo "::error::ehyp not found: $EHYP" >&2; exit 2; }
[ -f "$TOML" ] || { echo "::error::config missing: $TOML" >&2; exit 2; }
[ -f "$RAW" ]  || { echo "::error::disk missing: $RAW" >&2; exit 2; }
echo "config=$TOML disk=$RAW serial=$SER"

cleanup() {
  for r in 1 2 3 4 5 6 7 8; do
    live=$(ps -eo pid,stat,comm | awk '($3=="ehyp")&&$2!~/Z/{print $1}')
    [ -z "$live" ] && break
    for p in $live; do kill -9 "$p" 2>/dev/null; done
    sleep 1
  done
}

MD5_BEFORE="$(md5sum "$RAW" | cut -d' ' -f1)"
cleanup
rm -f "$SER" "$SRV"
PORT=$(( 18090 + RANDOM % 500 ))

setsid "$EHYP" serve --config "$TOML" --listen "127.0.0.1:$PORT" \
  --agent-listen "0.0.0.0:$AGENT_PORT" </dev/null >"$SRV" 2>&1 &
ok=0
reason=""
end=$(( $(date +%s) + TMO ))
while [ "$(date +%s)" -lt "$end" ]; do
  sleep 2
  E=$(curl -s --max-time 6 -X POST "127.0.0.1:$PORT/api/command" -H "Content-Type: application/json" \
        -d '{"command":"agent","agent_path":"/exec","agent_body":"{\"sh\":\"uname -a\"}","timeout_sec":8}' 2>/dev/null)
  if echo "$E" | grep -q '"ok":true'; then
    ok=1; reason="AGENT: $(echo "$E" | sed 's/.*"output":"//;s/\\n.*//' | head -c 80)"; break
  fi
  # Fallback: OSes that only reach a serial login/prompt. We require a real login/getty marker, NOT an
  # early firmware banner (BdsDxe appears long before the guest runs), so this does not pass a non-boot.
  if [ -f "$SER" ] && tr -d '\000' <"$SER" 2>/dev/null | tr -d '\r' | grep -aqE 'login:|Password:'; then
    ok=2; reason="SERIAL: reached login prompt"; break
  fi
done

# Stop the VM (let destructors flush the overlay), then wait for the process to exit.
curl -s --max-time 4 -X POST "127.0.0.1:$PORT/api/command" -H "Content-Type: application/json" \
  -d '{"command":"stop"}' >/dev/null 2>&1
cleanup
MD5_AFTER="$(md5sum "$RAW" | cut -d' ' -f1)"

rc=0
if [ "$ok" = 0 ]; then
  echo "REGRESS FAIL [$OS]: no agent connection and no console marker within ${TMO}s"
  rc=1
else
  echo "REGRESS OK [$OS]: $reason"
fi
if [ "$MD5_BEFORE" = "$MD5_AFTER" ]; then
  echo "DISK UNCHANGED_OK [$OS] md5=$MD5_BEFORE"
else
  echo "::error::DISK MODIFIED [$OS] before=$MD5_BEFORE after=$MD5_AFTER"
  rc=1
fi
if [ "$rc" != 0 ] && [ -f "$SER" ]; then
  echo "--- serial tail ---" >&2
  tr -d '\000' <"$SER" 2>/dev/null | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -25 >&2 || true
fi
exit "$rc"
