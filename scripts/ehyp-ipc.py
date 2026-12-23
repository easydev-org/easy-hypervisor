#!/usr/bin/env python3
"""Minimal EHYP-IPC/1 client (stdlib only) for the control socket.

Usage: ehyp-ipc.py <endpoint> <command-json> [timeout_sec]

Endpoint: `tcp:HOST:PORT` (all platforms; used on Windows) or a Unix socket path (Unix).
Prints the reply payload (JSON) and exits 0 when the reply carries "ok": true.
"""
import json
import socket
import sys

PROTO = "EHYP-IPC/1"


def parse_endpoint(ep):
    if ep.startswith("tcp:"):
        host, port = ep[4:].rsplit(":", 1)
        return socket.AF_INET, (host, int(port))
    return socket.AF_UNIX, ep


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    ep = sys.argv[1]
    cmd = json.loads(sys.argv[2])
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 40.0
    family, addr = parse_endpoint(ep)
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(addr)
    payload = json.dumps(cmd).encode()
    frame = ("%s 1 %s %d\n" % (PROTO, cmd.get("command", "cmd"), len(payload))).encode() + payload
    s.sendall(frame)
    buf = b""
    while b"\n" not in buf:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    if b"\n" not in buf:
        print(json.dumps({"ok": False, "error": "no reply header"}))
        sys.exit(1)
    hdr, rest = buf.split(b"\n", 1)
    parts = hdr.decode().split()
    n = int(parts[-1])
    while len(rest) < n:
        d = s.recv(65536)
        if not d:
            break
        rest += d
    s.close()
    reply = rest[:n].decode(errors="replace")
    sys.stdout.write(reply)
    try:
        ok = json.loads(reply).get("ok") is True
    except Exception:
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
