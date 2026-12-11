# easy-hypervisor (ehyp) booting + driving the 7 easyfsmod appliance disks

Goal: for the 7 published `fileos-*-app` disks (linux, freebsd, netbsd, openbsd, dragonfly,
illumos, solaris), (1) confirm qemu boots them and reaches the guest, and (2) — WITHOUT modifying
the disks — boot each with ehyp and reach the guest (easyvm-agent over the reverse channel, driven
via `POST /api/command`).

## CRITICAL: "不改盘" (do not modify the published disks)

Earlier testing booted the raw disks with `overlay = false`, which let OVMF/the guest write to the
**published images** (ESP, boot blocks, fs journal) and corrupted them. This is fixed:

- **ehyp**: `[[disks]] overlay = true` makes a per-boot copy-on-write copy (reflink, else a
  sparse copy) in `work_dir`; the source is opened read-only and never written. VERIFIED: the
  disk's md5 is byte-identical before and after a boot (`UNCHANGED_OK`).
- **qemu**: `-drive ...,snapshot=on` gives the same guarantee. VERIFIED for all 7.

All 7 disks were re-downloaded from `ghcr.io/easydev-org/easyfsmod` after the corruption was found,
so they are pristine.

## Mechanism (how ehyp reaches the guest agent)

easyfsmod appliances run `easyvm-agent -connect 10.0.2.2:47590` at boot. qemu's user-net maps
`10.0.2.2:<port>` -> host `127.0.0.1:<port>`. ehyp provides the same bridge in-process:
`crates/easy-hypervisor-vmm/src/net_forward.rs` — a slirp-style TCP forwarder that proxies the
guest's TCP to `10.0.2.2:47590` onto host `127.0.0.1:47590`, where ehyp's `AgentListener`
(`serve --agent-listen 0.0.0.0:47590`) accepts the agent and speaks protocol v2. `/api/command`
`{"command":"agent","agent_path":"/exec","agent_body":"{\"sh\":\"uname -a\"}"}` runs commands.

Key fixes that made the bridge work:
- Distinct **gateway MAC** (52:55:0a:00:02:02) vs the NIC/guest MAC, else the guest drops ARP
  replies that look like they came from itself.
- ARP replies only for gateway/DNS (not the guest's own IP) so NetBSD's DAD doesn't see a conflict.
- TCP frames to the guest use the guest NIC MAC as Ethernet dst.
- Per-loop `pump_forwarder`/`flush_rx` so host→guest data reaches an idle guest.
- MSI-X on virtio-net, with `pending_msi` as a queue and per-loop `drain_pci_msi` so an idle guest
  still gets its RX completion.
- DHCP reply: gateway src MAC, computed UDP checksum, ≥300-byte payload, L2-unicast to chaddr.

## Status matrix — VERIFIED (2026-12-10)

| OS       | qemu boots+reaches guest | ehyp boots | ehyp reaches guest | ehyp blocker |
|----------|--------------------------|------------|--------------------|--------------|
| freebsd  | ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — |
| linux    | ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — |
| netbsd   | ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — |
| openbsd  | ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — (fixed: virtio-net hdr num_buffers=1) |
| illumos  | ✅ QEMU_AGENT_CONNECTED   | ✅ login   | ❌                  | `vioif0: DL_ATTACH_REQ failed errno 22` (virtio-net not accepted) |
| dragonfly| ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — (fixed: legacy 0.9.5 virtio transport for blk+net via EASYEMU_{BLK,NET}_LEGACY=1) |
| solaris  | ✅ QEMU_AGENT_CONNECTED (e1000) | ✅ login | ❌             | `vtionet` does not attach virtio-net-pci; needs an e1000 NIC |

All ehyp boots use `overlay = true`; every disk's md5 was verified unchanged (`UNCHANGED_OK`).

## Evidence

### qemu (all 7, `-snapshot`, disks byte-identical)
```
== freebsd  :: QEMU_AGENT_CONNECTED ('127.0.0.1', 57712) :: disk=UNCHANGED_OK
== linux    :: QEMU_AGENT_CONNECTED ('127.0.0.1', 44360) :: disk=UNCHANGED_OK
== netbsd   :: QEMU_AGENT_CONNECTED ('127.0.0.1', 57246) :: disk=UNCHANGED_OK
== illumos  :: QEMU_AGENT_CONNECTED ('127.0.0.1', 46200) :: disk=UNCHANGED_OK
== openbsd  :: QEMU_AGENT_CONNECTED ('127.0.0.1', 49948) :: disk=UNCHANGED_OK
== dragonfly:: QEMU_AGENT_CONNECTED ('127.0.0.1', 52378) :: disk=UNCHANGED_OK
== solaris  :: QEMU_AGENT_CONNECTED ('127.0.0.1', 37348) :: disk=UNCHANGED_OK   (e1000)
```

### ehyp (reachable, `overlay=true`, disk UNCHANGED_OK)
```
freebsd  /exec uname -a -> FreeBSD fileos-freebsd 15.0-RELEASE ... GENERIC amd64
linux    /exec uname -a -> Linux easyfsmod-debian 6.12.117+deb13-amd64 ... GNU/Linux
netbsd   /exec uname -a -> NetBSD fileos-netbsd 11.1 ... amd64
openbsd  /exec uname -a -> OpenBSD easyfsmod-openbsd.my.domain 7.8 GENERIC#54 amd64
dragonfly /exec uname -a -> DragonFly easyfsmod-dragonfly 6.4-RELEASE ... #11 ... amd64  (EASYEMU_{BLK,NET}_LEGACY=1)
```

### The virtio-net `num_buffers` fix (OpenBSD)
Per virtio 1.x a modern device MUST report `num_buffers` in the RX header even without
`MRG_RXBUF`. OpenBSD's `vio` drops every RX frame whose `num_buffers == 0`, so its `dhcpleased`
never got an OFFER and the agent never dialed. Setting `num_buffers = 1` (header bytes 10..12)
made OpenBSD complete DHCP and connect.

## Remaining work
- **illumos**: boots fully, but `vioif0: DL_ATTACH_REQ failed errno 22`. `vioif` attaches the device
  (both modern 0x1041 and legacy 0x1000) yet `DL_ATTACH` (MAC dlpi) fails at `mac_register`. Needs
  its exact cap/config expectations (likely full MSI-X vector delivery + ring caps) satisfied.
- **solaris**: boots fully; `vtionet` rejects virtio-net (modern AND legacy). An e1000 (82540EM)
  NIC model is now implemented (`EASYEMU_NIC=e1000`, PM+MSI caps, legacy TX/RX rings); Solaris
  enumerates it and reads its full PCI config, but its `e1000g` driver still declines to map BAR0,
  so the NIC does not come up yet. (qemu's `-device e1000` reaches the agent on the same disk, so the
  remaining gap is a driver-attach detail, not the slirp backend.)
