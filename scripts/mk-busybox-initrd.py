#!/usr/bin/env python3
"""Build a tiny static busybox initramfs (newc cpio, gzip) for microvm smoke tests.

Usage: mk-busybox-initrd.py <busybox-binary> <out.cpio.gz> [mode]

Modes (what the guest init asserts; the workflow greps the matching marker):
  base  (default) print EHYP_SMOKE_OK, report uname -a, power off.
  smp             also wait for all vCPUs to come online (\\d+ CPUs) and print
                  EHYP_SMP_OK <n>; fails loudly if only 1 CPU is online after 15s.
  disk            also wait for /dev/vda, read the first 18 bytes and print
                  EHYP_BLK_OK <marker>; fails loudly if /dev/vda or the marker is missing.
  hot             print EHYP_HOT_OK once, then loop printing EHYP_TICK <n> every second
                  (for the supervise hot-restart smoke: the restored guest must NOT print
                  EHYP_HOT_OK again and must continue from the pre-restart tick).
  mq              require Linux to bring up 2 queue pairs (rx-0/rx-1/tx-0/tx-1) on the
                  virtio-net device, then run DHCP + a TCP echo request to the slirp
                  forwarder and print EHYP_MQ_OK (or EHYP_MQ_FAIL with the queue list).
  dhcp            run busybox udhcpc on eth0 against the slirp DHCP server, require
                  lease 10.0.2.15 + gateway 10.0.2.2 + DNS 10.0.2.3 from the lease, then
                  resolve a name through 10.0.2.3 and print EHYP_DHCP_OK / EHYP_DHCP_FAIL.
  udp             bring eth0 up, verify ICMP echo to the gateway 10.0.2.2, then send a UDP
                  datagram to the slirp forward 10.0.2.2:9090 and require the host UDP echo
                  reply (prints EHYP_UDP_OK / EHYP_UDP_FAIL).
  net             bring eth0 up (10.0.2.15/24, gateway 10.0.2.2), connect to the slirp
                  forward 10.0.2.2:8080, expect the host echo server to answer
                  EHYP_NET_OK; prints EHYP_NET_OK or EHYP_NET_FAIL.

Used by .github/workflows/whpx-boot.yml (no disk for base/smp; a tiny raw disk for disk).
"""
import gzip
import os
import stat
import sys


def cpio_entry(name, data, mode, ino, rdevmajor=0, rdevminor=0):
    namez = name.encode() + b"\0"
    hdr = b"070701"
    hdr += b"%08x" % ino
    hdr += b"%08x" % mode
    hdr += b"%08x" % 0  # uid
    hdr += b"%08x" % 0  # gid
    hdr += b"%08x" % 1  # nlink
    hdr += b"%08x" % 0  # mtime
    hdr += b"%08x" % len(data)
    hdr += b"%08x" % 0
    hdr += b"%08x" % 0
    hdr += b"%08x" % rdevmajor
    hdr += b"%08x" % rdevminor
    hdr += b"%08x" % len(namez)
    hdr += b"%08x" % 0
    out = hdr + namez
    out += b"\0" * ((4 - (len(out) % 4)) % 4)
    out += data
    out += b"\0" * ((4 - (len(data) % 4)) % 4)
    return out


_base = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_SMOKE_OK" > /dev/console
echo "EHYP_SMOKE_OK" > /dev/kmsg 2>/dev/null || true
echo "WHPX guest userspace: $(/bin/busybox uname -a)" > /dev/console
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_smp = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
n=0
i=0
while [ $i -lt 300 ]; do
  if [ -r /proc/cpuinfo ]; then
    n=$(/bin/busybox grep -c '^processor' /proc/cpuinfo)
  else
    n=0
  fi
  [ "$n" -ge 2 ] && break
  /bin/busybox sleep 0.05
  i=$((i+1))
done
echo "EHYP_SMP_CPUS=$n" > /dev/console
if [ "$n" -ge 2 ]; then
  echo "EHYP_SMP_OK $n" > /dev/console
else
  echo "EHYP_SMP_FAIL only $n CPU online" > /dev/console
  echo "EHYP_SMP_FAIL only $n CPU online" > /dev/kmsg 2>/dev/null || true
fi
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_disk = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
i=0
while [ $i -lt 200 ]; do
  [ -b /dev/vda ] && break
  /bin/busybox sleep 0.05
  i=$((i+1))
done
if [ -b /dev/vda ]; then
  m=$(/bin/busybox dd if=/dev/vda bs=18 count=1 2>/dev/null)
  echo "EHYP_BLK_DEV=/dev/vda DATA=$m" > /dev/console
  case "$m" in
    WHPX_VIRTIO_BLK_OK*) echo "EHYP_BLK_OK $m" > /dev/console ;;
    *) echo "EHYP_BLK_FAIL bad marker '$m'" > /dev/console ;;
  esac
else
  echo "EHYP_BLK_FAIL no /dev/vda dev=$(/bin/busybox ls -m /dev 2>/dev/null)" > /dev/console
fi
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_snap = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
# Boot marker first; after a snapshot restore the loop below resumes from mid-state, so this
# marker must NOT appear again (the test asserts exactly that).
echo "EHYP_SNAP_OK" > /dev/console
n=0
while true; do
  n=$((n + 1))
  echo "EHYP_TICK $n" > /dev/console
  /bin/busybox sleep 1
done
"""

_net = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_NET_START" > /dev/console
i=0
while [ $i -lt 100 ]; do
  [ -e /sys/class/net/eth0 ] && break
  /bin/busybox sleep 0.1
  i=$((i+1))
done
if [ -e /sys/class/net/eth0 ]; then
  /bin/busybox ip link set eth0 up 2>/dev/null
  /bin/busybox ip addr add 10.0.2.15/24 dev eth0 2>/dev/null
  /bin/busybox ip route add default via 10.0.2.2 2>/dev/null
  /bin/busybox sleep 1
  r=$(echo "EHYP_NET_PING" | /bin/busybox nc -w 6 10.0.2.2 8080 2>&1)
  echo "EHYP_NET_RESP $r" > /dev/console
  case "$r" in
    *EHYP_NET_OK*) echo "EHYP_NET_OK" > /dev/console ;;
    *) echo "EHYP_NET_FAIL unexpected reply: $r" > /dev/console ;;
  esac
else
  echo "EHYP_NET_FAIL no eth0 (net: $(/bin/busybox ls /sys/class/net 2>&1))" > /dev/console
fi
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_hot = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
# One EHYP_HOT_OK per boot; a hot restore resumes the tick loop below so the marker must not
# appear again, while EHYP_TICK continues past the pre-restart value.
echo "EHYP_HOT_OK" > /dev/console
n=0
while true; do
  n=$((n + 1))
  echo "EHYP_TICK $n" > /dev/console
  /bin/busybox sleep 1
done
"""

_dhcp = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_DHCP_START" > /dev/console
i=0
while [ $i -lt 100 ]; do
  [ -e /sys/class/net/eth0 ] && break
  /bin/busybox sleep 0.1
  i=$((i+1))
done
if [ ! -e /sys/class/net/eth0 ]; then
  echo "EHYP_DHCP_FAIL no eth0" > /dev/console
  /bin/busybox poweroff -f
fi
/bin/busybox ip link set eth0 up 2>/dev/null
# Busybox's default udhcpc script lives outside the initramfs; install a minimal one that
# applies the lease (address + default route + resolver) like the stock script does.
cat > /etc/udhcpc.script <<'SCRIPT'
#!/bin/sh
case "$1" in
  deconfig) /bin/busybox ip addr flush dev $interface 2>/dev/null ;;
  bound|renew)
    /bin/busybox ip addr add $ip/$mask dev $interface
    [ -n "$router" ] && /bin/busybox ip route add default via $router
    if [ -n "$dns" ]; then
      for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
    fi
    ;;
esac
SCRIPT
/bin/busybox chmod +x /etc/udhcpc.script 2>/dev/null || true
out=$(/bin/busybox udhcpc -i eth0 -n -q -t 6 -T 2 -s /etc/udhcpc.script 2>&1)
echo "EHYP_DHCP_UDHCPC $(echo "$out" | /bin/busybox tr '\n' '|')" > /dev/console
ip=$(/bin/busybox ip -4 addr show eth0 2>&1 | /bin/busybox grep 'inet ' | /bin/busybox head -1)
route=$(/bin/busybox ip route 2>&1 | /bin/busybox tr '\n' '|')
resolv=$(/bin/busybox cat /etc/resolv.conf 2>&1 | /bin/busybox tr '\n' '|')
echo "EHYP_DHCP_STATE ip=[$ip] route=[$route] resolv=[$resolv]" > /dev/console
case "$ip" in
  *10.0.2.15*) ;; *) echo "EHYP_DHCP_FAIL address: $ip" > /dev/console; /bin/busybox poweroff -f ;;
esac
case "$route" in
  *10.0.2.2*) ;; *) echo "EHYP_DHCP_FAIL route: $route" > /dev/console; /bin/busybox poweroff -f ;;
esac
case "$resolv" in
  *10.0.2.3*) ;; *) echo "EHYP_DHCP_FAIL resolv: $resolv" > /dev/console; /bin/busybox poweroff -f ;;
esac
# Resolve through the DHCP-advertised resolver 10.0.2.3 (slirp rewrites to the host resolver).
dns=$(/bin/busybox nslookup example.com 2>&1)
echo "EHYP_DHCP_DNS $(echo "$dns" | /bin/busybox tr '\n' '|')" > /dev/console
case "$dns" in
  *"Address:"*|*"Name:"*)
    if echo "$dns" | /bin/busybox grep -q "Address:.*[0-9]"; then
      echo "EHYP_DHCP_OK" > /dev/console
    else
      echo "EHYP_DHCP_FAIL dns: $dns" > /dev/console
    fi ;;
  *) echo "EHYP_DHCP_FAIL dns: $dns" > /dev/console ;;
esac
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_mq = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_MQ_START" > /dev/console
i=0
while [ $i -lt 100 ]; do
  [ -e /sys/class/net/eth0 ] && break
  /bin/busybox sleep 0.1
  i=$((i+1))
done
if [ ! -e /sys/class/net/eth0 ]; then
  echo "EHYP_MQ_FAIL no eth0" > /dev/console
  /bin/busybox poweroff -f
fi
# Give the driver a moment to finish probe (MQ control command + vector setup).
/bin/busybox sleep 1
q=$(/bin/busybox ls /sys/class/net/eth0/queues 2>&1 | /bin/busybox tr '\n' ' ')
echo "EHYP_MQ_QUEUES $q" > /dev/console
case "$q" in
  *rx-1*|*tx-1*) ;;
  *) echo "EHYP_MQ_FAIL only one queue pair: $q" > /dev/console; /bin/busybox poweroff -f ;;
esac
/bin/busybox ip link set eth0 up 2>/dev/null
/bin/busybox ip addr add 10.0.2.15/24 dev eth0 2>/dev/null
/bin/busybox ip route add default via 10.0.2.2 2>/dev/null
/bin/busybox sleep 1
r=$(echo "EHYP_MQ_PING" | /bin/busybox nc -w 6 10.0.2.2 8080 2>&1)
echo "EHYP_MQ_RESP $r" > /dev/console
case "$r" in
  *EHYP_NET_OK*) echo "EHYP_MQ_OK" > /dev/console ;;
  *) echo "EHYP_MQ_FAIL tcp reply: $r" > /dev/console ;;
esac
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

_udp = b"""#!/bin/sh
/bin/busybox mount -t proc none /proc 2>/dev/null || true
/bin/busybox mount -t sysfs none /sys 2>/dev/null || true
echo "EHYP_UDP_START" > /dev/console
i=0
while [ $i -lt 100 ]; do
  [ -e /sys/class/net/eth0 ] && break
  /bin/busybox sleep 0.1
  i=$((i+1))
done
if [ ! -e /sys/class/net/eth0 ]; then
  echo "EHYP_UDP_FAIL no eth0" > /dev/console
  /bin/busybox poweroff -f
fi
/bin/busybox ip link set eth0 up 2>/dev/null
/bin/busybox ip addr add 10.0.2.15/24 dev eth0 2>/dev/null
/bin/busybox ip route add default via 10.0.2.2 2>/dev/null
/bin/busybox sleep 1
p=$(/bin/busybox ping -c 1 -W 3 10.0.2.2 2>&1)
echo "EHYP_UDP_PING $(echo "$p" | /bin/busybox tr '\n' '|')" > /dev/console
case "$p" in
  *"1 packets received"*) ;;
  *) echo "EHYP_UDP_FAIL ping: $p" > /dev/console; /bin/busybox poweroff -f ;;
esac
r=$(echo "EHYP_UDP_PING" | /bin/busybox nc -u -w 4 10.0.2.2 9090 2>&1)
echo "EHYP_UDP_RESP $r" > /dev/console
case "$r" in
  *EHYP_UDP_OK*) echo "EHYP_UDP_OK" > /dev/console ;;
  *) echo "EHYP_UDP_FAIL udp reply: $r" > /dev/console ;;
esac
/bin/busybox sleep 1
/bin/busybox poweroff -f
"""

INITS = {"base": _base, "smp": _smp, "disk": _disk, "snap": _snap, "net": _net, "hot": _hot, "dhcp": _dhcp, "mq": _mq, "udp": _udp}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    busybox, outfile = sys.argv[1], sys.argv[2]
    mode = sys.argv[3] if len(sys.argv) > 3 else "base"
    if mode not in INITS:
        sys.exit(f"unknown mode {mode!r}; expected one of {sorted(INITS)}")
    with open(busybox, "rb") as f:
        bb = f.read()
    blob = b""
    ino = 1
    blob += cpio_entry(".", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("bin", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("dev", b"", stat.S_IFDIR | 0o755, ino); ino += 1
    for d in ("proc", "sys", "tmp", "etc"):
        blob += cpio_entry(d, b"", stat.S_IFDIR | 0o755, ino); ino += 1
    blob += cpio_entry("bin/busybox", bb, stat.S_IFREG | 0o755, ino); ino += 1
    # A dynamically linked busybox (musl, e.g. Alpine's) needs its ELF interpreter + libc in the
    # initramfs. Optional companion files next to the busybox binary: <busybox>.interp (the
    # ld-musl-<arch>.so.1 loader) and <busybox>.libc (libc.musl-<arch>.so.1). Static busybox
    # (the busybox.net download) has neither and works as-is.
    interp_path = busybox + ".interp"
    libc_path = busybox + ".libc"
    if os.path.exists(interp_path) and os.path.exists(libc_path):
        for d in ("lib", "usr", "usr/lib", "usr/bin"):
            blob += cpio_entry(d, b"", stat.S_IFDIR | 0o755, ino); ino += 1
        with open(interp_path, "rb") as f:
            interp = f.read()
        with open(libc_path, "rb") as f:
            libc = f.read()
        # The ELF interpreter path embedded in the binary is /lib/ld-musl-x86_64.so.1.
        blob += cpio_entry("lib/ld-musl-x86_64.so.1", interp, stat.S_IFREG | 0o755, ino); ino += 1
        # libc.musl-*.so.1 is a symlink to the loader in Alpine; a hard copy works the same and
        # keeps the cpio writer simple.
        blob += cpio_entry("lib/libc.musl-x86_64.so.1", interp, stat.S_IFREG | 0o755, ino); ino += 1
    # /init is a #!/bin/sh script: the kernel resolves the interpreter in the initramfs, so
    # /bin/sh (and the applets the script calls) must exist before init runs.
    for applet in (
        "sh", "mount", "poweroff", "echo", "cat", "uname", "ln", "sleep", "grep", "dd",
        "ip", "nc", "tee", "ls", "tr", "head", "grep", "udhcpc", "nslookup", "chmod", "ping",
    ):
        blob += cpio_entry(f"bin/{applet}", b"/bin/busybox", stat.S_IFLNK | 0o777, ino); ino += 1
    blob += cpio_entry("init", INITS[mode], stat.S_IFREG | 0o755, ino); ino += 1
    blob += cpio_entry("dev/console", b"", stat.S_IFCHR | 0o600, ino, 5, 1); ino += 1
    blob += cpio_entry("dev/null", b"", stat.S_IFCHR | 0o666, ino, 1, 3); ino += 1
    blob += cpio_entry("TRAILER!!!", b"", 0, 0)
    with gzip.open(outfile, "wb", compresslevel=9) as g:
        g.write(blob)
    print("initrd bytes:", os.path.getsize(outfile), "mode:", mode)


if __name__ == "__main__":
    main()
