# CI: same-runner ehyp vs QEMU benchmark

`.github/workflows/bench-vs-qemu.yml` runs on a GitHub-hosted `ubuntu-26.04` runner (nested
`/dev/kvm`) and, for each interleaved round, runs **ehyp and QEMU back-to-back on the same host**
with the same Linux guest disk (q35/OVMF, 2 GiB, 1 vCPU, Skylake-Client-v4 CPU model, all 8 native
virtio devices: blk, net, rng, gpu, snd, input, serial, balloon). The initrd runs iobench
(4K/64K rand/seq qd1/8/16), rngbench, netbench, netrx, sndfair and devbench and prints markers.

`bench/ci/bench_native.py` parses 15 metrics and prints the same-runner medians (ehyp vs QEMU +
ratio); the workflow writes them to the job summary and uploads `summary.txt/json` + serial logs.

Guest disk artifact: `ghcr.io/easydev-org/easy-hypervisor-os:bench-linux-disk` (52 MB zstd; 200 MiB
raw: ESP with the Linux 7.3.9 bzImage + native-bench initrd + ext4 rootfs).

Run manually: `gh workflow run bench-vs-qemu.yml -R easydev-org/easy-hypervisor --ref feat/evio -f rounds=3`.
Local run: `python3 bench/ci/bench_native.py --disk disk.raw --ehyp dist/ehyp --rounds 3`.

## CPU model sweep (`--cpu-model`)

`bench_native.py --cpu-model <model[,model,...]>` applies the same CPU model to both VMMs:

| ehyp `cpu` (config) | QEMU `-cpu` |
|---|---|
| `skylake-client-v4` (default) | `Skylake-Client-v4` |
| `epyc-rome-v3` | `EPYC-Rome-v3` |
| `x86-64-v3` | `Haswell-noTSX` |
| `host` | `host` |

The workflow exposes the same as a `cpu_model` dispatch input, e.g.
`gh workflow run bench-vs-qemu.yml -f rounds=3 -f cpu_model=skylake-client-v4,epyc-rome-v3,x86-64-v3`.
Each model gets its own `====` median table in the job summary (`cpu_model=<name>` header); with
several models the summary.json is `{"models": [...]}`.

## Cloud Hypervisor comparison (`ch_compare=1`)

`bench/ci/bench_ch.py` runs the same interleaved rounds with **ehyp / QEMU / Cloud Hypervisor
v55** on one runner and one guest disk. CH boots the guest kernel + initrd directly
(`--kernel/--initramfs`), so the workflow extracts them from the disk's ESP
(`bench/ci/extract_esp.py`, or mtools when present) and downloads the `cloud-hypervisor-static`
v55.0 binary. CH has no in-process user/slirp NIC (its `--net` needs a TAP fd + CAP_NET_ADMIN,
which hosted runners lack) and no in-process virtio-gpu/snd/input/serial ports, so only the blk
(iobench) and rng metrics are comparable for CH — net/gpu/snd/serial show `n/a`.

Trigger: `gh workflow run bench-vs-qemu.yml -R easydev-org/easy-hypervisor --ref feat/evio -f rounds=3 -f ch_compare=1`.
Local: `python3 bench/ci/bench_ch.py --disk disk.raw --ehyp dist/ehyp --ch ch-static --kernel vmlinuz --initramfs initrd.cpio.gz --rounds 3`.

## TAP mode (`--tap` / `tap=1`)

With ehyp's in-process slirp/NAT backend removed, the network comparison is TAP for every VMM.
`--tap` runs each VMM inside `unshare -Urn` where a wrapper creates `bentap0` + bridge `benbr0`
(root in the user namespace can do TUNSETIFF; no host CAP_NET_ADMIN needed — verified on this
host). ehyp uses `[network] tap = "bentap0"` + `up = true`, QEMU `-netdev tap,ifname=bentap0`,
Cloud Hypervisor `--net tap=bentap0,…`. `netbench`/`netrx` only use AF_PACKET, so the bridge
needs no DHCP server. Trigger: `gh workflow run bench-vs-qemu.yml -f rounds=3 -f tap=1 -f ch_compare=1`.
