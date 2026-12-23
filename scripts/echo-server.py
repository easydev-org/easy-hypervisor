#!/usr/bin/env python3
"""Tiny one-shot TCP echo server for the WHPX virtio-net/slirp smoke (stdlib only).

Usage: echo-server.py <port> [--reply-prefix TEXT] [--max-conns N]

Listens on 127.0.0.1:<port> and for each accepted connection reads up to 4 KiB and
replies "<prefix><data>". The WHPX smoke configures
    [network] forward = ["tcp:8080:127.0.0.1:<port>"]
so the guest's connection to 10.0.2.2:8080 (the in-process slirp gateway) is bridged to
this host listener, proving the virtio-net TX/RX path and the slirp TCP forwarder work.
"""
import socket
import sys


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    port = int(args[0])
    prefix = "EHYP_NET_OK host got: "
    max_conns = 0
    i = 1
    while i < len(args):
        if args[i] == "--reply-prefix":
            prefix = args[i + 1]; i += 2
        elif args[i] == "--max-conns":
            max_conns = int(args[i + 1]); i += 2
        else:
            sys.exit(f"unknown argument {args[i]!r}")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    print(f"echo server listening on 127.0.0.1:{port}", flush=True)
    n = 0
    while True:
        conn, _ = srv.accept()
        try:
            data = conn.recv(4096)
            conn.sendall((prefix + data.decode(errors="replace")).encode())
        finally:
            conn.close()
        n += 1
        if max_conns and n >= max_conns:
            break
    srv.close()


if __name__ == "__main__":
    main()
