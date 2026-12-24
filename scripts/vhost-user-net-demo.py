#!/usr/bin/env python3
"""Minimal vhost-user-net user-space back-end: forwards Ethernet frames between a guest's
virtio-net queues and either a host TAP (``--tap``) or a built-in ARP/ICMP gateway responder.

Purpose: verify ehyp's vhost-user-net *data plane* (P2-3), not just the control handshake. It
speaks the vhost-user protocol subset the front-end uses (``crates/easy-hypervisor-vmm/src/
vhost_user.rs`` / ``virtio_vhost_user.rs``):

  GET_FEATURES / SET_FEATURES / SET_OWNER / GET_PROTOCOL_FEATURES / SET_PROTOCOL_FEATURES /
  GET_QUEUE_NUM / SET_MEM_TABLE (memfd fds via SCM_RIGHTS) / SET_VRING_NUM / SET_VRING_ADDR /
  SET_VRING_BASE / SET_VRING_KICK / SET_VRING_CALL / SET_VRING_ERR / SET_VRING_ENABLE

Data plane: split virtqueues (rx0=queue 0, tx0=queue 1, ctrl=2), 12-byte virtio-net header
(VIRTIO_F_VERSION_1, no MRG_RXBUF/CSUM/TSO). TX buffers are read from guest memory and either
written to the TAP (``--tap``) or answered by the built-in DHCP/ARP/ICMP gateway at 10.0.2.2;
frames are delivered into guest RX buffers and both used rings + call eventfds are updated.

Usage (self-contained data-plane test, no host networking needed):
    vhost-user-net-demo.py --socket /tmp/vun.sock --mac 52:54:00:12:34:56
    # guest: ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0; ping -c 2 10.0.2.2

With a real host TAP:
    vhost-user-net-demo.py --socket /tmp/vun.sock --tap vun-tap0
"""
import argparse
import ctypes
import mmap
import os
import select
import socket
import struct
import sys
import threading

# vhost-user message ids (see vhost_user.rs)
GET_FEATURES = 1
SET_FEATURES = 2
SET_OWNER = 3
RESET_OWNER = 4
SET_MEM_TABLE = 5
SET_VRING_NUM = 8
SET_VRING_ADDR = 9
SET_VRING_BASE = 10
GET_VRING_BASE = 11
SET_VRING_KICK = 12
SET_VRING_CALL = 13
SET_VRING_ERR = 14
GET_PROTOCOL_FEATURES = 15
SET_PROTOCOL_FEATURES = 16
GET_QUEUE_NUM = 17
SET_VRING_ENABLE = 18
SET_STATUS = 39

VERSION_MASK = 0x3
REPLY_MASK = 1 << 2
NEED_REPLY_MASK = 1 << 3

# Feature bits the guest-visible front-end offers (MAC | STATUS | PROTOCOL_FEATURES | VERSION_1).
F_MAC = 1 << 5
F_STATUS = 1 << 16
F_PROTOCOL_FEATURES = 1 << 30
F_VERSION_1 = 1 << 32
BACKEND_FEATURES = F_MAC | F_STATUS | F_PROTOCOL_FEATURES | F_VERSION_1
# Protocol features: none (no REPLY_ACK, no MQ, no CONFIG) — the minimal handshake.
PROTOCOL_FEATURES = 0

VIRTQ_DESC_F_NEXT = 1
VIRTQ_DESC_F_WRITE = 2
NET_HDR_LEN = 12
GATEWAY_IP = bytes([10, 0, 2, 2])
GUEST_IP = bytes([10, 0, 2, 15])
GUEST_MAC = bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
GATEWAY_MAC = bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x57])


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


class MemRegion:
    def __init__(self, gpa, size, userspace_addr, fd_offset, fd):
        self.gpa = gpa
        self.size = size
        self.userspace_addr = userspace_addr
        self.fd_offset = fd_offset
        # Map the backing memfd (shared; the guest CPU writes through it in the VMM).
        total = fd_offset + size
        self.mm = mmap.mmap(fd, total, flags=mmap.MAP_SHARED,
                            prot=mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
        self.mv = memoryview(self.mm)

    def hva_offset(self, hva):
        off = (hva - self.userspace_addr) + self.fd_offset
        if off < 0 or off >= len(self.mv):
            raise IndexError(f"hva {hva:#x} outside region")
        return off


class NetBackend:
    def __init__(self, mac=GUEST_MAC, tap_name=None):
        self.guest_mac = mac
        self.tap_fd = None
        if tap_name:
            self.tap_fd = self._open_tap(tap_name)
        self.regions = []
        self.queues = {}       # index -> dict(num, desc, avail, used, kick, call, enabled, last_avail, last_used)
        self.lock = threading.Lock()
        self.pending_rx = []   # frames waiting for an RX buffer
        self.stop = False
        self.rx_used = 0

    # ---------- TAP ----------
    @staticmethod
    def _open_tap(name):
        TUNSETIFF = 0x400454CA
        IFF_TAP, IFF_NO_PI = 0x0002, 0x1000
        fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode(), IFF_TAP | IFF_NO_PI)
        import fcntl
        try:
            fcntl.ioctl(fd, TUNSETIFF, ifr)
        except OSError as e:
            os.close(fd)
            raise SystemExit(f"TUNSETIFF {name}: {e}")
        return fd

    # ---------- memory translation ----------
    def locate(self, addr, length):
        """Translate a ring pointer (HVA, from SET_VRING_ADDR) or a buffer/descriptor address
        (GPA, from a vring descriptor) into (memoryview, offset) in the mapped memfd."""
        for r in self.regions:
            off = (addr - r.userspace_addr) + r.fd_offset
            if 0 <= off and off + length <= len(r.mv):
                return r.mv, off
        for r in self.regions:
            if r.gpa <= addr and addr + length <= r.gpa + r.size:
                off = r.fd_offset + (addr - r.gpa)
                return r.mv, off
        raise IndexError(f"address {addr:#x}+{length} outside SET_MEM_TABLE regions")

    def read_mem(self, hva, length):
        mv, off = self.locate(hva, length)
        return bytes(mv[off:off + length])

    def write_mem(self, hva, data):
        mv, off = self.locate(hva, len(data))
        mv[off:off + len(data)] = data

    # ---------- virtqueue primitives ----------
    def ring_header(self, q):
        # avail: flags u16, idx u16; used: flags u16, idx u16
        mv, a = self.locate(q["avail"], 4)
        return struct.unpack_from("<H", mv, a + 2)[0]

    def avail_head(self, q, slot):
        mv, a = self.locate(q["avail"], 4 + 2 * q["num"])
        return struct.unpack_from("<H", mv, a + 4 + 2 * (slot % q["num"]))[0]

    def used_push(self, q, head, written):
        mv, u = self.locate(q["used"], 4 + 8 * q["num"])
        pos = q["last_used"] % q["num"]
        struct.pack_into("<II", mv, u + 4 + 8 * pos, head, written)
        q["last_used"] = (q["last_used"] + 1) & 0xFFFF
        struct.pack_into("<H", mv, u + 2, q["last_used"])

    def walk_chain(self, q, head):
        """Return (list of (addr, len, write), total_len) for the descriptor chain starting at head."""
        chain = []
        idx = head
        guard = 0
        while guard < 512:
            guard += 1
            mv, d = self.locate(q["desc"] + idx * 16, 16)
            addr, length, flags, nxt = struct.unpack_from("<QIHH", mv, d)
            chain.append((addr, length, bool(flags & VIRTQ_DESC_F_WRITE)))
            if not (flags & VIRTQ_DESC_F_NEXT):
                break
            idx = nxt
        return chain

    @staticmethod
    def signal(fd):
        if fd is not None:
            try:
                os.write(fd, struct.pack("<Q", 1))
            except OSError:
                pass

    # ---------- frame handling ----------
    def handle_tx_frame(self, frame):
        if len(frame) < 14:
            return
        if self.tap_fd is not None:
            try:
                os.write(self.tap_fd, frame)
            except OSError:
                pass
            return
        # Built-in gateway: answer ARP for 10.0.2.2 and ICMP echo to 10.0.2.2.
        et = struct.unpack_from(">H", frame, 12)[0]
        if et == 0x0806 and len(frame) >= 42:
            op = struct.unpack_from(">H", frame, 20)[0]
            if op == 1:
                sha, spa, tha, tpa = frame[22:28], frame[28:32], frame[32:38], frame[38:42]
                if tpa == GATEWAY_IP:
                    reply = bytearray(42)
                    reply[0:6] = sha
                    reply[6:12] = GATEWAY_MAC
                    reply[12:14] = b"\x08\x06"
                    struct.pack_into(">H", reply, 14, 1)
                    struct.pack_into(">H", reply, 16, 0x0800)
                    reply[18], reply[19] = 6, 4
                    struct.pack_into(">H", reply, 20, 2)
                    reply[22:28] = GATEWAY_MAC
                    reply[28:32] = GATEWAY_IP
                    reply[32:38] = sha
                    reply[38:42] = spa
                    self.pending_rx.append(bytes(reply))
            return
        if et == 0x0800 and len(frame) >= 14 + 20:
            ip = frame[14:]
            ihl = (ip[0] & 0x0F) * 4
            if ip[9] == 1 and ip[16:20] == GATEWAY_IP and len(ip) >= ihl + 8 and ip[ihl] == 8:
                src_ip, dst_ip = ip[12:16], ip[16:20]
                icmp = ip[ihl:]
                icmp_reply = bytearray(icmp)
                icmp_reply[0] = 0
                icmp_reply[2:4] = b"\x00\x00"
                struct.pack_into(">H", icmp_reply, 2, checksum(bytes(icmp_reply)))
                ipr = bytearray(20)
                ipr[0] = 0x45
                total = 20 + len(icmp_reply)
                struct.pack_into(">H", ipr, 2, total)
                ipr[8] = 64
                ipr[9] = 1
                ipr[12:16] = dst_ip
                ipr[16:20] = src_ip
                struct.pack_into(">H", ipr, 10, checksum(bytes(ipr)))
                eth = frame[6:12] + GATEWAY_MAC + b"\x08\x00"
                self.pending_rx.append(bytes(eth) + bytes(ipr) + bytes(icmp_reply))
            return

    def deliver_rx(self):
        q = self.queues.get(0)
        if not q or not q.get("enabled") or not q.get("num"):
            return
        progressed = False
        while self.pending_rx:
            avail_idx = self.ring_header(q)
            if q["last_avail"] == avail_idx:
                break
            head = self.avail_head(q, q["last_avail"])
            chain = self.walk_chain(q, head)
            writable = [(a, l) for a, l, w in chain if w]
            if not writable:
                q["last_avail"] = (q["last_avail"] + 1) & 0xFFFF
                break
            frame = self.pending_rx[0]
            total = NET_HDR_LEN + len(frame)
            cap = sum(l for _, l in writable)
            if cap < total:
                break  # wait for a bigger RX buffer
            data = b"\x00" * NET_HDR_LEN + frame
            off = 0
            for addr, length in writable:
                n = min(length, len(data) - off)
                if n > 0:
                    self.write_mem(addr, data[off:off + n])
                    off += n
                if off >= len(data):
                    break
            self.pending_rx.pop(0)
            self.used_push(q, head, total)
            q["last_avail"] = (q["last_avail"] + 1) & 0xFFFF
            progressed = True
        if progressed:
            self.signal(q.get("call"))

    def process_tx(self):
        q = self.queues.get(1)
        if not q or not q.get("enabled") or not q.get("num"):
            return
        progressed = False
        while True:
            avail_idx = self.ring_header(q)
            if q["last_avail"] == avail_idx:
                break
            head = self.avail_head(q, q["last_avail"])
            chain = self.walk_chain(q, head)
            data = bytearray()
            for addr, length, _w in chain:
                data += self.read_mem(addr, length)
            frame = bytes(data[NET_HDR_LEN:])
            q["last_avail"] = (q["last_avail"] + 1) & 0xFFFF
            self.used_push(q, head, len(data))
            progressed = True
            if frame:
                self.handle_tx_frame(frame)
        if progressed:
            self.signal(q.get("call"))
        self.deliver_rx()

    def data_loop(self):
        while not self.stop:
            fds = []
            for q in self.queues.values():
                if q.get("kick") is not None:
                    fds.append(q["kick"])
            if self.tap_fd is not None:
                fds.append(self.tap_fd)
            if not fds:
                threading.Event().wait(0.01)
                continue
            r, _, _ = select.select(fds, [], [], 0.05)
            with self.lock:
                if self.tap_fd is not None and self.tap_fd in r:
                    try:
                        frame = os.read(self.tap_fd, 65536)
                        if frame:
                            self.pending_rx.append(frame)
                    except OSError:
                        pass
                for idx, q in self.queues.items():
                    if q.get("kick") in r:
                        try:
                            os.read(q["kick"], 8)
                        except OSError:
                            pass
                        if idx == 1:
                            self.process_tx()
                        else:
                            self.deliver_rx()
                # RX buffers may have been added even without a TX kick.
                self.deliver_rx()

    # ---------- vhost-user protocol ----------
    def close_clients(self):
        self.stop = True
        for q in self.queues.values():
            for key in ("kick", "call", "err"):
                fd = q.get(key)
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        self.queues.clear()
        for r in self.regions:
            try:
                r.mv.release()
                r.mm.close()
            except Exception:
                pass
        self.regions.clear()
        self.pending_rx.clear()


def _recv_exact(conn, n, fds):
    """Read exactly n bytes (0 = nothing) and any SCM_RIGHTS fds that arrive with the chunks."""
    data = b""
    while len(data) < n:
        msg, anc, _flags, _addr = conn.recvmsg(n - len(data), socket.CMSG_SPACE(4 * 32))
        if not msg:
            return None
        data += msg
        for level, typ, cdata in anc:
            if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                cnt = len(cdata) // 4
                fds.extend(struct.unpack(f"{cnt}i", cdata[:cnt * 4]))
    return data


def recv_msg(conn):
    fds = []
    hdr = _recv_exact(conn, 12, fds)
    if hdr is None:
        return None
    request, flags, size = struct.unpack("<III", hdr)
    # Some senders attach the fd to the header, others to the payload chunk; the loop above
    # collects fds from every chunk of the header read, and the payload read collects the rest.
    data = b"" if size == 0 else _recv_exact(conn, size, fds)
    if data is None:
        return None
    return request, flags, data, fds


def send_msg(conn, request, payload=b"", reply=False):
    flags = 1 | (REPLY_MASK if reply else 0)
    conn.sendall(struct.pack("<III", request, flags, len(payload)) + payload)


def serve_connection(conn, args):
    be = NetBackend(mac=bytes.fromhex(args.mac.replace(":", "")), tap_name=args.tap)
    loop_thread = None
    try:
        while True:
            msg = recv_msg(conn)
            if msg is None:
                break
            request, flags, data, fds = msg
            if request == GET_FEATURES:
                send_msg(conn, GET_FEATURES, struct.pack("<Q", BACKEND_FEATURES), reply=True)
            elif request == GET_PROTOCOL_FEATURES:
                send_msg(conn, GET_PROTOCOL_FEATURES, struct.pack("<Q", PROTOCOL_FEATURES), reply=True)
            elif request == GET_QUEUE_NUM:
                send_msg(conn, GET_QUEUE_NUM, struct.pack("<Q", 3), reply=True)
            elif request == SET_FEATURES:
                pass
            elif request == SET_OWNER:
                pass
            elif request == RESET_OWNER:
                pass
            elif request == SET_PROTOCOL_FEATURES:
                pass
            elif request == SET_MEM_TABLE:
                n = struct.unpack_from("<I", data, 0)[0]
                regions = []
                for i in range(n):
                    base = 8 + i * 32
                    gpa, size, uaddr, fd_off = struct.unpack_from("<QQQQ", data, base)
                    fd = fds[i] if i < len(fds) else -1
                    regions.append(MemRegion(gpa, size, uaddr, fd_off, fd))
                be.regions = regions
                if args.verbose:
                    for r in regions:
                        print(f"[vun] region gpa={r.gpa:#x} size={r.size:#x} hva={r.userspace_addr:#x}", file=sys.stderr)
            elif request == SET_VRING_NUM:
                idx, num = struct.unpack_from("<II", data, 0)
                be.queues.setdefault(idx, {"last_avail": 0, "last_used": 0})["num"] = num
            elif request == SET_VRING_ADDR:
                idx, _flags, desc, used, avail, _log = struct.unpack_from("<IIQQQQ", data, 0)
                q = be.queues.setdefault(idx, {"last_avail": 0, "last_used": 0})
                q.update({"desc": desc, "used": used, "avail": avail})
            elif request == SET_VRING_BASE:
                idx, base = struct.unpack_from("<II", data, 0)
                q = be.queues.setdefault(idx, {"last_avail": 0, "last_used": 0})
                q["last_avail"] = base
                q["last_used"] = base
            elif request in (SET_VRING_KICK, SET_VRING_CALL, SET_VRING_ERR):
                idx = struct.unpack_from("<I", data, 0)[0]
                fd = fds[0] if fds else None
                q = be.queues.setdefault(idx, {"last_avail": 0, "last_used": 0})
                key = {SET_VRING_KICK: "kick", SET_VRING_CALL: "call", SET_VRING_ERR: "err"}[request]
                q[key] = fd
            elif request == SET_VRING_ENABLE:
                idx, enable = struct.unpack_from("<II", data, 0)
                q = be.queues.setdefault(idx, {"last_avail": 0, "last_used": 0})
                q["enabled"] = bool(enable)
                if enable and loop_thread is None:
                    loop_thread = threading.Thread(target=be.data_loop, daemon=True)
                    loop_thread.start()
            elif request == SET_STATUS:
                if args.verbose:
                    print(f"[vun] SET_STATUS {struct.unpack_from('<Q', data, 0)[0]}", file=sys.stderr)
            elif request == GET_VRING_BASE:
                idx = struct.unpack_from("<I", data, 0)[0]
                q = be.queues.get(idx, {})
                send_msg(conn, GET_VRING_BASE, struct.pack("<II", idx, q.get("last_avail", 0)), reply=True)
            else:
                if args.verbose:
                    print(f"[vun] unhandled request {request}", file=sys.stderr)
            if flags & NEED_REPLY_MASK:
                # REPLY_ACK not negotiated, but never leave a caller hanging.
                send_msg(conn, request, struct.pack("<I", 0), reply=True)
    finally:
        be.close_clients()
        try:
            conn.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--socket", required=True, help="Unix socket path the VMM connects to")
    ap.add_argument("--mac", default="52:54:00:12:34:56", help="guest MAC (informational)")
    ap.add_argument("--tap", default=None, help="forward frames to this host TAP instead of the built-in gateway")
    ap.add_argument("--once", action="store_true", help="serve one client then exit")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    srv.listen(4)
    if args.verbose:
        print(f"[vun] listening on {args.socket}", file=sys.stderr)
    try:
        while True:
            conn, _ = srv.accept()
            t = threading.Thread(target=serve_connection, args=(conn, args), daemon=True)
            t.start()
            if args.once:
                t.join()
                break
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        try:
            os.unlink(args.socket)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
