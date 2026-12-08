# tools

`pull-qcow2-parallel.sh <tag> [segments]`

Pulls `ghcr.io/easydev-org/easyvm-linux:linux-<tag>-vm` (the single qcow2 OCI layer)
into `/tmp/disks/linux-<tag>-vm.qcow2` using **16 parallel HTTP Range requests**.

Why: the cluster's egress proxy caps a single connection to ~236 KB/s, so a 5–7 GB
disk takes hours (and frequently dies mid-transfer at ~5 GB with `unexpected EOF`).
16 parallel ranges aggregate to ~20 MB/s, finishing in a few minutes.

Critical detail: segments MUST be concatenated in **numeric** order. A plain
`cat seg/*` sorts lexically (2, 10, 11, …) and silently corrupts the qcow2. The
script chunks with `-r start-end` and re-cats by index, then verifies the final
size against the manifest layer size; `qemu-img check` reports "No errors".

Requires: `crane`, `curl`, `python3`, HTTPS_PROXY pointing at mihomo.
