# easy-hypervisor (ehyp) booting + driving the 7 easyfsmod appliance disks

Goal: for the 7 published `fileos-*-app` disks (linux, freebsd, netbsd, openbsd, dragonfly,
illumos, solaris), (1) confirm qemu boots them and reaches the guest, and (2) — WITHOUT modifying
the disks — boot each with ehyp and reach the guest (easyvm-agent over the reverse channel, driven
via `POST /api/command`).

## CRITICAL: "不改盘" (do not modify the published disks)

Earlier testing booted the raw disks with `overlay = false`, which let OVMF/the guest write to the
**published images** (ESP, boot blocks, fs journal) and corrupted them. This is fixed:

- **ehyp**: `disk = "..."` (or `[[disks]] overlay = true`) makes a per-boot copy-on-write copy (reflink, else a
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
| dragonfly| ✅ QEMU_AGENT_CONNECTED   | ✅         | ✅ /exec uname -a   | — (fixed: legacy 0.9.5 virtio transport for blk via `[storage] controller = "virtio-blk-legacy"` and for net via `[network] device`) |
| solaris  | ✅ QEMU_AGENT_CONNECTED (e1000/e1000e) | ✅ login | ⚠️ early-boot | q35: virtio-net never gets a devi instance (ddi_get_instance=-1) → vtionet attach fails; i440fx works. Use e1000/e1000e on ehyp |

All ehyp boots use `overlay = true`; every disk's md5 was verified unchanged (`UNCHANGED_OK`).

### Re-verified after the feat/easyos seam merge (2026-12-12)

Merged the `feat/easyos` backend-neutral seams (`VcpuSetup`/`GuestMem`/`inject_interrupt`)
and the `hv_easyos` backend into `easy-hypervisor-vmm` as a **pure-incremental** change
(no device-model edits; `machine_create`/`machine_run` only changed `setup_*` signatures from
`&VcpuFd`+`self.memory.write_obj` to `&mut impl VcpuSetup`+`&impl GuestMem`, semantic-identical).

Re-ran the 7-OS `ehyp` sweep (overlay=true, md5-checked) on the merged binary:

| OS | agent `/exec uname -a` | disk |
|----|------------------------|------|
| freebsd   | ✅ CONNECTED t=8s  | UNCHANGED_OK |
| linux     | ✅ CONNECTED t=12s | UNCHANGED_OK |
| netbsd    | ✅ CONNECTED t=12s | UNCHANGED_OK |
| openbsd   | ✅ CONNECTED t=22s | UNCHANGED_OK |
| dragonfly | ✅ CONNECTED t=30s | UNCHANGED_OK |
| illumos   | ✅ CONNECTED t=26s | UNCHANGED_OK |
| solaris   | ✅ boots to `solaris console login:` on serial (e1000e); agent not connected (known: q35 virtio-net / e1000e DHCP gap, unchanged by merge) | UNCHANGED_OK |

Unit tests: 187 pass (incl. 10 `hv_easyos`). Disk md5s identical to pre-sweep baseline for all 7.
The merge therefore changes **zero** runtime behaviour on the KVM/7-OS path.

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
dragonfly /exec uname -a -> DragonFly easyfsmod-dragonfly 6.4-RELEASE ... #11 ... amd64  (config: `[storage] controller = "virtio-blk-legacy"`)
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
- **solaris**: ROOT CAUSE FOUND (qemu 10.2.1 + OVMF, dtrace-verified end-to-end). On `-machine q35`
  Solaris' `vtionet` (virtio-net driver) fails to attach; on `pc-i440fx` the *same* disk, same QEMU,
  same OVMF attaches `vtionet0` and DHCPs. The earlier "DMA above 4 GiB" theory is **retracted**: q35
  fails at 2G and 3G too, and VTIO's internal return codes were shown to be identical on both
  machines (so it is neither a DMA-limit issue nor a VTIO data-path failure).

  The exact failure chain (dtrace on the guest, driven over the reverse agent via an e1000 NIC so
  the agent connects on q35 regardless):

  1. `vtionet_attach` installs and is *called* on q35 (probe `fbt:vtionet:vtionet_attach:entry` fires),
     but returns `0xffffffff` (DDI_FAILURE) **before** it calls `pci_config_setup`,
     `ddi_regs_map_setup`, `ddi_dma_*`, `ddi_intr_*` or `mac_alloc` — zero resource-setup calls seen.
  2. Disassembly of `/kernel/drv/amd64/vtionet` shows the very first action of `vtionet_attach` is
     `idx = ddi_get_instance(dip)` then `ddi_soft_state_zalloc(vtionet_statep, idx)`; if it returns
     nonzero it immediately `return DDI_FAILURE` (0x3f8a in `vtionet_attach`).
  3. dtrace confirms the split precisely:
     - q35:   `ddi_get_instance:return = 4294967295` (-1)  → `ddi_soft_state_zalloc(idx=-1) = 4294967295` → attach aborts.
     - i440fx: `ddi_soft_state_zalloc = 0` → attach proceeds and succeeds.
  4. `_init` (0x4420) calls `ddi_soft_state_init(&vtionet_statep, 0x178, nitems=1)` — the soft-state
     table allows exactly one instance, so a `ddi_get_instance()==-1` can never be zalloc'd.

  Why is `ddi_get_instance` -1 on q35? The virtio-net node exists in the devi tree
  (`/devices/pci@0,0/pci1af4,1@4`, `compatible` includes `pci1af4,1`) but is **never bound to an
  instance**: `prtconf` shows `pci1af4,1 (driver not attached)` with **no instance number**, and
  `/etc/path_to_inst` has **no vtionet entry** — whereas on i440fx `prtconf` shows
  `pci1af4,1, instance #0` and `path_to_inst` has `"/pci@0,0/pci1af4,1@5" 0 "vtionet"`. The node on
  q35 also lacks the `pci-msix-capid-pointer` property that the frame-buffer nexus exports on i440fx
  (the q35 virtio-blk node *does* have it and attaches fine). This is a **Solaris PCIe-nexus
  enumeration issue on q35**: the device is seen but not instantiated, so any driver that requires a
  valid `ddi_get_instance()` (vtionet hard-requires it) cannot attach.

  Ruled out by direct experiment (all still fail on q35, all succeed on i440fx):
  - memory size / DMA > 4 GiB (fails at 2G and 3G);
  - slot / path (`bus=pcie.0,addr=0x5` still fails; i440fx with a brand-new `@6` still succeeds);
  - MSI-X on/off (`vectors=0`, `mq=off`, `mq=on,vectors=8`), modern vs transitional
    (`disable-legacy=on`, `virtio-net-pci-non-transitional` — the latter has device-id 0x1041 and is
    not matched by the alias at all), `x-pcie-extcap-init=off`, `acpi-index=4/9`;
  - "which device sits where": q35 + an extra virtio-blk at the same slot attaches fine
    (`pci1af4,2@5` → instance #1), and q35 + a real MSI-X NIC (`e1000e`) attaches fine — only
    virtio-net specifically is left uninstantiated;
  - persisted device state: `devfsadm -C` full rebuild does not help.

  QEMU side is byte-identical between the two machines for virtio-net (`info pci` / `info qtree`:
  same BARs I/O `@0x6120`, mem `0x810a1000`, MSI-X BAR4 `0x800004000`, IRQ 10 pin A, same virtio-net
  feature set; only `x-pcie-ext-tag` differs, which was also ruled out). So the divergence is
  entirely inside the Solaris device framework's q35 enumeration, not in the device model.

  Practical consequence (matches easyfsmod's own design choice): Solaris is served by **e1000 (INTx)
  or e1000e (MSI-X PCIe)** on ehyp; virtio-net is not a viable Solaris path on `q35`. On `i440fx`,
  virtio-net works (`vtionet0`, DHCP, agent connects) — but ehyp ships the `q35`-style layout.
  (`error: no suitable video mode found` appears on every config and is harmless; the console just
  switches to VGA after `boot_archive` under `-display none`.)
