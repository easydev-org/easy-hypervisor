#!/bin/bash
# regress-microvm.sh — boot the three easyfsmod microvm guests (debian / freebsd / netbsd) under
# easy-hypervisor and assert each reaches its readiness marker. Self-contained; no benchmark tooling.
#
# These are the direct-kernel `microvm` guests (virtio-mmio, no firmware), using the kernels + rootfs
# disks under /opt/bsdkern. Each is booted with acpi on/off exactly as its OS requires (see hb.py
# profiles) and the console marker that means "guest userspace is up".
#
# Env: EHYP_BIN (default /usr/local/bin/ehyp), BSDKERN (default /opt/bsdkern), per-guest timeout 120s.
# Exit 0 iff all three reach their marker.
set -u
EHYP="${EHYP_BIN:-/usr/local/bin/ehyp}"
BSDKERN="${BSDKERN:-/opt/bsdkern}"
TMO="${MICROVM_TIMEOUT:-180}"
[ -x "$EHYP" ] || { echo "::error::ehyp not found: $EHYP" >&2; exit 2; }

# Fetch any missing kernel/rootfs from GHCR (so this also runs on a fresh GitHub-hosted runner). The
# files are single-layer OCI artifacts; ghcr-fetch.sh uses curl+retry (no oras/crane). The rootfs blobs
# are zstd-compressed raw disks (debian.raw.zst etc), so we decompress to a sparse raw file.
GHCR_REPO="${GHCR_MICROVM_REPO:-ghcr.io/easydev-org/easyvm-microvm}"
fetch_file() { # fetch_file <tag> <dest>   (verbatim: kernel images)
  [ -s "$2" ] && { echo "have $2"; return 0; }
  mkdir -p "$(dirname "$2")"
  bash "$(dirname "$0")/ghcr-fetch.sh" "$GHCR_REPO" "$1" "$2"
}
fetch_zst_raw() { # fetch_zst_raw <tag> <dest.raw>   (blob is .raw.zst -> decompress sparse)
  [ -s "$2" ] && { echo "have $2"; return 0; }
  mkdir -p "$(dirname "$2")"
  local z="$2.zst"
  bash "$(dirname "$0")/ghcr-fetch.sh" "$GHCR_REPO" "$1" "$z"
  zstd -d --sparse -f "$z" -o "$2"
  rm -f "$z"
}
fetch_file microvm-bzImage  "$BSDKERN/microvm-bzImage"
fetch_file freebsd-kern.bin "$BSDKERN/freebsd-kern.bin"
fetch_file netbsd-MICROVM   "$BSDKERN/netbsd-MICROVM"
fetch_zst_raw rootfs-debian-minimal-disk  "$BSDKERN/debian.raw"
fetch_zst_raw rootfs-freebsd-minimal-disk "$BSDKERN/freebsd.raw"
fetch_zst_raw rootfs-netbsd-minimal-disk  "$BSDKERN/netbsd.raw"

cleanup() {
  for r in 1 2 3 4 5 6 7 8; do
    live=$(ps -eo pid,stat,comm | awk '($3=="ehyp")&&$2!~/Z/{print $1}')
    [ -z "$live" ] && break
    for p in $live; do kill -9 "$p" 2>/dev/null; done
    sleep 1
  done
}

# run_guest <tag> <kernel> <acpi:true|false> <cmdline> <ready-regex> [<diskfile>]
run_guest() {
  local tag="$1" kernel="$2" acpi="$3" cmdline="$4" ready="$5" disk="$6"
  [ -f "$kernel" ] || { echo "::error::missing kernel $kernel" >&2; return 1; }
  local wd; wd="$(mktemp -d /tmp/mvm-$tag.XXXXXX)"
  local ser="$wd/serial.log"
  local toml="$wd/m.toml"
  {
    echo 'machine = "microvm"'
    echo 'memory_mib = 1024'
    echo 'vcpus = 1'
    echo "work_dir = \"$wd\""
    echo "serial_log = \"$ser\""
    echo "kernel = \"$kernel\""
    echo "cmdline = \"$cmdline\""
    echo 'mptable = true'
    echo 'pit = true'
    echo 'irqchip = "kernel"'
    if [ "$acpi" = "false" ]; then
      printf '\n[acpi]\ntables = false\n'
    fi
    if [ -n "$disk" ]; then
      [ -f "$disk" ] || { echo "::error::missing disk $disk" >&2; return 1; }
      local md5b; md5b="$(md5sum "$disk" | cut -d' ' -f1)"
      printf 'disk = "%s"\n' "$disk"
    fi
  } > "$toml"

  cleanup
  "$EHYP" run --config "$toml" >"$wd/run.out" 2>&1 &
  local pid=$!
  local ok=0 end=$(( $(date +%s) + TMO ))
  while [ "$(date +%s)" -lt "$end" ]; do
    sleep 2
    if [ -f "$ser" ] && tr -d '\000' <"$ser" 2>/dev/null | tr -d '\r' | grep -aqE "$ready"; then ok=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
  done
  kill -9 "$pid" 2>/dev/null; cleanup

  local rc=0
  if [ "$ok" = 1 ]; then echo "MICROVM OK [$tag]: matched '$ready'"; else
    echo "::error::MICROVM FAIL [$tag]: no '$ready' within ${TMO}s"; rc=1
    echo "--- serial tail ($tag) ---" >&2
    tr -d '\000' <"$ser" 2>/dev/null | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -20 >&2 || true
  fi
  if [ -n "$disk" ]; then
    local md5a; md5a="$(md5sum "$disk" | cut -d' ' -f1)"
    if [ "$md5b" = "$md5a" ]; then echo "DISK UNCHANGED_OK [$tag]"; else
      echo "::error::DISK MODIFIED [$tag] $md5b -> $md5a"; rc=1; fi
  fi
  return "$rc"
}

rc=0
run_guest debian  "$BSDKERN/microvm-bzImage"  true  "console=ttyS0 root=/dev/vda rw rootfstype=ext4" "login:" "$BSDKERN/debian.raw"  || rc=1
run_guest freebsd "$BSDKERN/freebsd-kern.bin" true  "console=comconsole vfs.root.mountfrom=ufs:/dev/vtbd0" "Mounting late filesystems" "$BSDKERN/freebsd.raw" || rc=1
run_guest netbsd  "$BSDKERN/netbsd-MICROVM"   false "root=ld0a console=com rw" "login:" "$BSDKERN/netbsd.raw" || rc=1

[ "$rc" = 0 ] && echo "MICROVM GROUP: ALL OK" || echo "MICROVM GROUP: FAILURES"
exit "$rc"
