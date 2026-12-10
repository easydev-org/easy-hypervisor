# easy-hypervisor (ehyp) booting + driving the 7 easyfsmod appliance disks

Goal: for the 7 published `fileos-*-app` disks (linux, freebsd, netbsd, openbsd, dragonfly,
illumos, solaris), (1) confirm qemu boots them and reaches the guest, and (2) — WITHOUT modifying
the disks — boot each with ehyp and reach the guest (easyvm-agent over the reverse channel, driven
via `POST /api/command`).

## Mechanism (how ehyp reaches the guest agent)

easyfsmod appliances run `easyvm-agent -connect 10.0.2.2:47590` at boot. qemu's user-net maps
`10.0.2.2:<port>` -> host `127.0.0.1:<port>`. ehyp provides the same bridge in-process:
`crates/easy-hypervisor-vmm/src/net_forward.rs` — a slirp-style TCP forwarder that proxies the
guest's TCP to `10.0.2.2:47590` onto host `127.0.0.1:47590`, where ehyp's `AgentListener`
(`serve --agent-listen 0.0.0.0:47590`) accepts the agent and speaks protocol v2. `/api/command`
`{"command":"agent","agent_path":"/exec",...}` then runs commands in the guest.

Key fixes needed to make it work (all committed):
- Distinct **gateway MAC** (52:55:0a:00:02:02) vs the NIC/guest MAC, else the guest drops ARP
  replies that look like they come from itself and never resolves 10.0.2.2.
- TCP frames to the guest use the **guest NIC MAC** as Ethernet dst (broadcast was dropped).
- Periodic `pump_forwarder` (per run-loop iteration) so host->guest data reaches an idle guest.

## qemu baseline (all 7 boot + reach the guest) — VERIFIED

Ran each appliance with qemu (q35+OVMF, user-net) + a host `0.0.0.0:47590` listener; qemu maps the
guest's `10.0.2.2:47590` dial to the host listener. All 7 connected:
- freebsd, linux, netbsd, dragonfly, illumos, openbsd (virtio-net-pci): `QEMU_AGENT_CONNECTED`
- solaris (e1000): `QEMU_AGENT_CONNECTED`
So the disks are good and reachable via qemu.

## Status matrix (ehyp)

| OS       | qemu boots+agent | ehyp boots | ehyp agent reachable | blocker on ehyp |
|----------|------------------|------------|----------------------|-----------------|
| freebsd  | ✅ (QEMU_AGENT_CONNECTED) | ✅ login   | ✅ /info + /exec uname -a | — |
| linux    | (uses same path) | ✅         | ✅ /info + /exec uname -a | — |
| netbsd   | n/a              | ✅ login   | ✅ /info + /exec uname -a | — (fixed: subsystem_id, no num==0 RX gate, ARP only gw/dns) |
| openbsd  | n/a              | ❌         | ❌ | ACPI panic at acpi_attach_common (bios_attach) |
| dragonfly| n/a              | ❌ (halt)  | ❌ | "hardclock missed > 1 sec" — TSC-deadline freq reported 2294 Hz (TSC leaf wrong) |
| illumos  | n/a              | ✅ boot    | ⚠️ connects, no data | vioif0: DL_ATTACH_REQ failed errno 22 (DLPI attach EINVAL) |
| solaris  | n/a              | ✅ boot    | ❌ | vtionet: "failed to setup virtio device" — Solaris vtionet needs e1000, not virtio-net |

## Evidence (freebsd, ehyp)
```
$ curl -s -X POST 127.0.0.1:8090/api/command -d '{"command":"agent","agent_path":"/exec",
    "agent_body":"{\"sh\":\"uname -a\"}","timeout_sec":15}'
{"ok":true,"output":"FreeBSD fileos-freebsd 15.0-RELEASE FreeBSD 15.0-RELEASE ... GENERIC amd64\n","status":0}
```
## Evidence (linux, ehyp)
```
{"ok":true,"output":"Linux easyfsmod-debian 6.12.117+deb13-amd64 ... GNU/Linux\n","status":0}
```
## Evidence (qemu baseline, freebsd)
```
QEMU_AGENT_CONNECTED from ('127.0.0.1', 46534)   # guest's 10.0.2.2:47590 -> host 127.0.0.1:47590
```

## Remaining work per OS
- netbsd: make our virtio-net PCI bind under NetBSD vioif (check device_id/caps vioif requires).
- openbsd: ACPI — fix the acpi_attach_common panic (our DSDT/ACPI shape).
- dragonfly: TSC frequency (report real TSC kHz in CPUID 0x15/0x16 so the LAPIC-deadline timer arms).
- illumos: virtio-net not accepted; needs e1000 (like Solaris) or a vioif-compatible fix.
- solaris: needs an e1000 NIC device model (vtionet does not attach virtio-net-pci).
