#!/usr/bin/env python3
"""Tiny UDP echo server for the WHPX virtio-net/slirp UDP port-forward smoke (stdlib only).

Usage: udp-echo-server.py <port> [--reply-prefix TEXT]

Binds UDP 127.0.0.1:<port>; every datagram is answered with "<prefix><data>". The WHPX smoke
configures
    [network] forward = ["udp:9090:127.0.0.1:<port>"]
so the guest's datagram to 10.0.2.2:9090 is NATed by the in-process slirp to this host socket
and the reply comes back through the same mapping (proving the UDP slirp path, which the TCP
echo smoke does not exercise).
"""
import socket
import sys


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    port = int(args[0])
    prefix = "EHYP_UDP_OK host got: "
    i = 1
    while i < len(args):
        if args[i] == "--reply-prefix":
            prefix = args[i + 1]; i += 2
        else:
            sys.exit(f"unknown argument {args[i]!r}")
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", port))
    print(f"udp echo server listening on 127.0.0.1:{port}", flush=True)
    while True:
        data, peer = srv.recvfrom(4096)
        srv.sendto((prefix + data.decode(errors="replace")).encode(), peer)


if __name__ == "__main__":
    main()
