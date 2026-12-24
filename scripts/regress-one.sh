#!/bin/bash
# regress-one.sh — boot ONE easyfsmod OS disk (pc/UEFI) under easy-hypervisor and assert the guest.
#
# Works two ways:
#   1. As-is on a provisioned host: reads /disks/fileos/s7-<os>.toml (disk + OVMF already in place).
#   2. In CI on a fresh GitHub-hosted runner: the caller sets DISK_OVERRIDE (a raw disk it fetched), and
#      OVMF_CODE / OVMF_VARS (e.g. the apt `ovmf` firmware + a fresh VARS copy); this script writes a
#      temporary toml pointing at those instead of the s7 file.
#
# Usage: regress-one.sh <os>   (linux|freebsd|netbsd|openbsd|dragonfly|illumos|solaris)
# Env:  EHYP_BIN, FILEOS_DIR (default /disks/fileos), REGRESS_TIMEOUT (150), AGENT_PORT (47590),
#       DISK_OVERRIDE, OVMF_CODE, OVMF_VARS
set -u
OS="${1:?usage: regress-one.sh <os>}"
FILEOS_DIR="${FILEOS_DIR:-/disks/fileos}"
EHYP="${EHYP_BIN:-/usr/local/bin/ehyp}"
TMO="${REGRESS_TIMEOUT:-150}"
AGENT_PORT="${AGENT_PORT:-47590}"
BASE_TOML="$FILEOS_DIR/s7-${OS}.toml"

[ -x "$EHYP" ] || { echo "::error::ehyp not found: $EHYP" >&2; exit 2; }

WORKDIR="$(mktemp -d /tmp/regress-${OS}.XXXXXX)"
TOML="$WORKDIR/m.toml"
SER="$WORKDIR/serial.log"
SRV="$WORKDIR/serve.log"

# Build the effective toml. If DISK_OVERRIDE is set we copy the s7 template and repoint disk + firmware
# (the s7 paths are provisioned-host paths that won't exist on a fresh runner).
if [ -n "${DISK_OVERRIDE:-}" ]; then
  [ -f "$BASE_TOML" ] || { echo "::error::template missing: $BASE_TOML" >&2; exit 2; }
  [ -f "$DISK_OVERRIDE" ] || { echo "::error::disk missing: $DISK_OVERRIDE" >&2; exit 2; }
  sed -E \
    -e "s#^path *= *\"[^\"]*\"#path = \"${DISK_OVERRIDE}\"#" \
    -e "s#^code *= *\"[^\"]*\"#code = \"${OVMF_CODE:?OVMF_CODE required with DISK_OVERRIDE}\"#" \
    -e "s#^vars *= *\"[^\"]*\"#vars = \"${OVMF_VARS:?OVMF_VARS required with DISK_OVERRIDE}\"#" \
    -e "s#^work_dir *= *\"[^\"]*\"#work_dir = \"${WORKDIR}/ovl\"#" \
    -e "s#^serial_log *= *\"[^\"]*\"#serial_log = \"${SER}\"#" \
    "$BASE_TOML" > "$TOML"
  mkdir -p "$WORKDIR/ovl"
  RAW="$DISK_OVERRIDE"
else
  TOML="$BASE_TOML"
  SER="$(awk -F'"' '/^serial_log/{print $2; exit}' "$TOML" 2>/dev/null)"
  RAW="$(awk '/\[\[disks\]\]/{f=1} f&&/path/{gsub(/.*= *"/,"");gsub(/".*/,"");print;exit}' "$TOML" 2>/dev/null)"
  [ -f "$TOML" ] || { echo "::error::config missing: $TOML" >&2; exit 2; }
  [ -f "$RAW" ]  || { echo "::error::disk missing: $RAW" >&2; exit 2; }
fi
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

# --standalone: single-process daemon with the VM in-process; a startup config is required, and
# the config's work_dir/serial_log are used as-is (the default isolated leader would launch it as a
# child under a per-VM work dir).
setsid "$EHYP" serve --standalone --config "$TOML" --listen "127.0.0.1:$PORT" \
  --agent-listen "0.0.0.0:$AGENT_PORT" </dev/null >"$SRV" 2>&1 &
ok=0; reason=""
end=$(( $(date +%s) + TMO ))
while [ "$(date +%s)" -lt "$end" ]; do
  sleep 2
  E=$(curl -s --max-time 6 -X POST "127.0.0.1:$PORT/api/command" -H "Content-Type: application/json" \
        -d '{"command":"agent","text":"/exec","agent_body":"{\"sh\":\"uname -a\"}","timeout_sec":8}' 2>/dev/null)
  if echo "$E" | grep -q '"ok":true'; then
    ok=1; reason="AGENT: $(echo "$E" | sed 's/.*"output":"//;s/\\n.*//' | head -c 80)"; break
  fi
  if [ -f "$SER" ] && tr -d '\000' <"$SER" 2>/dev/null | tr -d '\r' | grep -aqE 'login:|Password:'; then
    ok=2; reason="SERIAL: reached login prompt"; break
  fi
done
curl -s --max-time 4 -X POST "127.0.0.1:$PORT/api/command" -H "Content-Type: application/json" \
  -d '{"command":"stop"}' >/dev/null 2>&1
cleanup
MD5_AFTER="$(md5sum "$RAW" | cut -d' ' -f1)"

rc=0
if [ "$ok" = 0 ]; then
  echo "REGRESS FAIL [$OS]: no agent connection and no login prompt within ${TMO}s"; rc=1
else
  echo "REGRESS OK [$OS]: $reason"
fi
if [ "$MD5_BEFORE" = "$MD5_AFTER" ]; then
  echo "DISK UNCHANGED_OK [$OS] md5=$MD5_BEFORE"
else
  echo "::error::DISK MODIFIED [$OS] before=$MD5_BEFORE after=$MD5_AFTER"; rc=1
fi
if [ "$rc" != 0 ] && [ -f "$SER" ]; then
  echo "--- serial tail ---" >&2
  tr -d '\000' <"$SER" 2>/dev/null | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -25 >&2 || true
fi
exit "$rc"
