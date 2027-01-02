#!/usr/bin/env python3
"""Same-runner benchmark: ehyp native virtio devices vs QEMU on the SAME Linux guest.

Runs on one machine/runner (e.g. GitHub-hosted ubuntu-24.04 with nested KVM): for every round the
ehyp run and the QEMU run are back-to-back, so host load affects both equally. Both VMMs use the
same guest kernel + initrd (inside the disk's ESP), the same q35/OVMF shape, 2 GiB, 1 vCPU, and
the same user-visible CPU model (ehyp default = Skylake-Client-v4; QEMU -cpu Skylake-Client-v4).

Guest benchmark tools (static binaries in the initrd, run by /init after boot):
  iobench   /dev/vda  O_DIRECT 4K/64K rand/seq read/write qd1/8/16
  rngbench  /dev/hwrng
  netbench  eth0 AF_PACKET TX 64B frames
  netrx     eth0 loopback RX
  sndfair   ALSA playback pacing (wall time + CPU%)
  devbench  gpu /dev/fb0 flush, serial vport, input, balloon

Usage:
  bench_native.py --disk disk.raw --ehyp dist/ehyp --rounds 3

Prints a per-round line and a final median table (ehyp vs qemu + ratio).
"""
import argparse, json, os, pathlib, re, shutil, signal, statistics, subprocess, sys, tempfile, time

METRICS = [
    "rand_r4k_qd1", "rand_r4k_qd8", "rand_r4k_qd16",
    "seq_r64k_qd1", "rand_r64k_qd8", "rand_r64k_qd16",
    "rand_w4k_qd1", "seq_w64k_qd1",
    "rng_mib_s", "net_tx_pps", "netrx_pps",
    "snd_wall_s", "snd_cpu_pct", "gpu_mib_s", "serial_bytes_s",
]


# CPU model names accepted by --cpu-model. ehyp uses the config name (`cpu = "..."`), QEMU gets
# the equivalent -cpu model (x86-64-v3 is ehyp's psABI baseline modelled after Haswell no-TSX).
CPU_MODELS = {
    "skylake-client-v4": "Skylake-Client-v4",
    "epyc-rome-v3": "EPYC-Rome-v3",
    "x86-64-v3": "Haswell-noTSX",
    "host": "host",
}


def qemu_cpu_for(model):
    if model in CPU_MODELS:
        return CPU_MODELS[model]
    return model


def find_ovmf():
    code = vars_ = None
    for d in ("/usr/share/OVMF", "/usr/share/ovmf", "/usr/share/qemu"):
        for c in ("OVMF_CODE_4M.fd", "OVMF_CODE.fd"):
            p = pathlib.Path(d) / c
            if code is None and p.is_file():
                code = str(p)
        for v in ("OVMF_VARS_4M.fd", "OVMF_VARS.fd"):
            p = pathlib.Path(d) / v
            if vars_ is None and p.is_file():
                vars_ = str(p)
    return code, vars_


def combined_ovmf(code_path, vars_path, out):
    """Build a single OVMF flash image (VARS at start, CODE at the top) for qemu -bios."""
    code = pathlib.Path(code_path).read_bytes()
    vars_ = pathlib.Path(vars_path).read_bytes()
    need = len(vars_) + len(code)
    total = 1 << 20
    while total < need and total < (4 << 20):
        total <<= 1
    img = bytearray([0xFF]) * total
    img[0:len(vars_)] = vars_
    img[total - len(code):] = code
    pathlib.Path(out).write_bytes(bytes(img))
    return str(out)


# TAP netns helper: run a VMM inside a fresh user+net namespace (root in the userns => it can
# create the TAP and attach it to a bridge, no host CAP_NET_ADMIN needed). The guest gets the
# same eth0 over virtio-net in every VMM; the bridge has no DHCP server, but netbench/netrx only
# use AF_PACKET TX/RX and bring eth0 up with ifconfig, so no IP configuration is needed.
TAP_NAME = "bentap0"
BRIDGE_NAME = "benbr0"


def tap_wrapper_cmd(inner_cmd, tap=TAP_NAME, bridge=BRIDGE_NAME):
    """sh -c script that sets up the TAP+bridge inside `unshare -Urn` and execs inner_cmd."""
    quoted = " ".join("'" + c.replace("'", "'\\''") + "'" for c in inner_cmd)
    script = (
        f"set -e; ip link add {bridge} type bridge 2>/dev/null || true; "
        f"ip tuntap add dev {tap} mode tap 2>/dev/null || true; "
        f"ip link set {tap} master {bridge} 2>/dev/null || true; "
        f"ip link set {tap} up 2>/dev/null || true; "
        f"ip link set {bridge} up 2>/dev/null || true; "
        f"ip link set lo up 2>/dev/null || true; "
        f"exec {quoted}"
    )
    return ["unshare", "-Urn", "sh", "-c", script]


def ehyp_toml(work, disk, code, vars_, vport_console, vport_fileos, serial, cpu_model=None, tap=None):
    cpu_line = f'\ncpu = "{cpu_model}"' if cpu_model else ""
    net_extra = ""
    if tap:
        net_extra = f'\ntap = "{tap}"\nup = true'
    return f'''machine = "q35"{cpu_line}
memory_mib = 2048
vcpus = 1
work_dir = "{work}/wd"
serial_log = "{serial}"
[firmware]
code = "{code}"
vars = "{vars_}"
[[disks]]
path = "{disk}"
overlay = false
[storage]
controller = "virtio-blk"
[display]
device = "virtio-gpu"
width = 1280
height = 800
sercon = true
[acpi]
tables = true
[irq]
allow_msi = true
allow_intx_fallback = true
[network]
device = "virtio-net"{net_extra}
[virtio]
evio_offer = true
[virtio.rng]
enabled = true
[virtio.balloon]
enabled = true
[virtio.input]
enabled = true
[virtio.evio-channel]
enabled = true
listen = "evrp:"
[virtio.evio-shmem]
enabled = true
size_mib = 16
[virtio.snd]
enabled = true
sink = "dummy"
[virtio.serial]
enabled = true
[[virtio.serial.port]]
name = "console"
backend = "console"
[[virtio.serial.port]]
name = "fileos"
backend = "file:{vport_fileos}"
'''


def qemu_cmd(qemu, work, disk, ovmf_combined, vport_console, vport_fileos, serial, cpu_model=None, tap=None):
    if tap:
        net_args = ["-netdev", f"tap,id=n0,ifname={tap},script=no,downscript=no", "-device", "virtio-net-pci,netdev=n0"]
    else:
        net_args = ["-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0"]
    return [
        qemu, "-enable-kvm", "-cpu", qemu_cpu_for(cpu_model or "skylake-client-v4"), "-m", "2048", "-smp", "1",
        "-machine", "q35", "-bios", ovmf_combined,
        "-drive", f"file={disk},if=none,format=raw,id=hd0,aio=io_uring",
        "-object", "iothread,id=io0",
        "-device", "virtio-blk-pci,drive=hd0,bootindex=1,iothread=io0",
    ] + net_args + [
        "-device", "virtio-rng-pci", "-device", "virtio-balloon-pci",
        "-device", "virtio-gpu-pci,xres=1280,yres=800",
        "-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci",
        "-audiodev", "none,id=snd0", "-device", "virtio-sound-pci,audiodev=snd0",
        "-device", "virtio-serial-pci,id=vs",
        "-chardev", f"file,id=c0,path={vport_console}",
        "-device", "virtserialport,bus=vs.0,chardev=c0,name=console",
        "-chardev", f"file,id=c1,path={vport_fileos}",
        "-device", "virtserialport,bus=vs.0,chardev=c1,name=fileos",
        "-nographic", "-monitor", "none", "-serial", f"file:{serial}", "-display", "none",
    ]


def parse_metrics(serial_text):
    """Parse benchmark lines; a metric repeated N times in one run (initrd loops) is reduced to
    its median, so single-run host jitter is damped."""
    s = serial_text.replace("\r", "")
    s = re.sub(r"\x1b\[[0-9;?=]*[A-Za-z]", "", s)
    vals = {}
    def add(k, v):
        vals.setdefault(k, []).append(v)
    for l in s.splitlines():
        l = l.strip()
        if l.startswith("IOBENCH NATIVE"):
            m = re.match(r"IOBENCH NATIVE (\S+) .*iops=(\d+)", l)
            if m and m.group(1) in METRICS:
                add(m.group(1), int(m.group(2)))
        elif l.startswith("RNGBENCH"):
            m = re.search(r"mib_s=([0-9.]+)", l)
            if m:
                add("rng_mib_s", float(m.group(1)))
        elif l.startswith("NETBENCH"):
            m = re.search(r"pps=(\d+)", l)
            if m:
                add("net_tx_pps", int(m.group(1)))
        elif l.startswith("NETRX"):
            m = re.search(r"pps=(\d+)", l)
            if m:
                add("netrx_pps", int(m.group(1)))
        elif l.startswith("SNDFAIR") and "wall=" in l:
            m1 = re.search(r"wall=([0-9.]+)s", l)
            m2 = re.search(r"cpu_pct=([0-9.]+)%", l)
            if m1:
                add("snd_wall_s", float(m1.group(1)))
            if m2:
                add("snd_cpu_pct", float(m2.group(1)))
        elif l.startswith("DEVBENCH NATIVE gpu"):
            m = re.search(r"mib_s=([0-9.]+)", l)
            if m:
                add("gpu_mib_s", float(m.group(1)))
        elif l.startswith("DEVBENCH NATIVE serial"):
            m = re.search(r"bytes_s=(\d+)", l)
            if m:
                add("serial_bytes_s", int(m.group(1)))
    out = {k: statistics.median(v) for k, v in vals.items()}
    out["_done"] = "NATIVE_BENCH_DONE" in s
    return out


def run_once(vmm, args, workroot, round_idx, extra_env=None):
    work = workroot / f"{vmm}-r{round_idx}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    (work / "wd").mkdir()
    disk = work / "disk.raw"
    shutil.copyfile(args.disk, disk)
    serial = work / "serial.log"
    vp_c = work / "vport-console.log"
    vp_f = work / "vport-fileos.log"
    log = open(work / "run.log", "wb")
    t0 = time.time()
    tap = getattr(args, "tap", None)
    if vmm == "ehyp":
        shutil.copyfile(args.ovmf_vars, work / "vars.fd")
        toml = ehyp_toml(work, disk, args.ovmf_code, work / "vars.fd", vp_c, vp_f, serial, args.cpu_model, tap)
        (work / "machine.toml").write_text(toml)
        cmd = [args.ehyp, "run", "--config", str(work / "machine.toml")]
    else:
        cmd = qemu_cmd(args.qemu, work, disk, args.ovmf_qemu, vp_c, vp_f, serial, args.cpu_model, tap)
    if tap:
        cmd = tap_wrapper_cmd(cmd, tap)
    env = dict(os.environ)
    if vmm == "ehyp" and extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if serial.exists():
            try:
                if "NATIVE_BENCH_DONE" in serial.read_text(errors="replace"):
                    break
            except Exception:
                pass
        time.sleep(0.3)
    t1 = time.time()
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait()
    log.close()
    text = serial.read_text(errors="replace") if serial.exists() else ""
    m = parse_metrics(text)
    m["_vmm"] = vmm
    m["_wall_s"] = round(t1 - t0, 1)
    m["_serial_path"] = str(serial)
    return m


def run_model(args, code, vars_, model):
    """Run interleaved ehyp/qemu rounds for one CPU model and print its median table."""
    args.cpu_model = model
    label = model or "skylake-client-v4"
    workroot = pathlib.Path(args.work or tempfile.mkdtemp(prefix="bench-native-"))
    workroot.mkdir(parents=True, exist_ok=True)
    args.ovmf_qemu = combined_ovmf(code, vars_, workroot / "qemu-ovmf.fd")
    print(f"\n##### cpu_model={label}  ehyp={args.ehyp} qemu={args.qemu} work={workroot}", flush=True)
    ehyp_extra_env = dict(x.split("=", 1) for x in args.ehyp_env if "=" in x)
    results = {"ehyp": [], "qemu": []}
    for r in range(args.rounds):
        for vmm in ("ehyp", "qemu"):
            m = run_once(vmm, args, workroot, r, ehyp_extra_env)
            results[vmm].append(m)
            print(f"round {r} {vmm}: done={m.get('_done')} wall={m['_wall_s']}s " +
                  " ".join(f"{k}={m[k]}" for k in METRICS if k in m), flush=True)
    print(f"\n=== medians (same-runner, interleaved rounds, cpu_model={label}) ===")
    print(f"{'metric':<16}{'ehyp':>12}{'qemu':>12}{'ratio':>9}  (n_ehyp, n_qemu)")
    summary = {"rounds": args.rounds, "cpu_model": label, "ehyp": [], "qemu": [], "medians": {}}
    summary["ehyp"] = [{k: v for k, v in m.items() if not k.startswith("_")} for m in results["ehyp"]]
    summary["qemu"] = [{k: v for k, v in m.items() if not k.startswith("_")} for m in results["qemu"]]
    for k in METRICS:
        a = [m[k] for m in results["ehyp"] if k in m]
        b = [m[k] for m in results["qemu"] if k in m]
        if not a or not b:
            continue
        ma, mb = statistics.median(a), statistics.median(b)
        ratio = (ma / mb) if mb else float("nan")
        summary["medians"][k] = {"ehyp": ma, "qemu": mb, "ratio": round(ratio, 3)}
        print(f"{k:<16}{ma:>12.1f}{mb:>12.1f}{ratio:>8.2f}x  ({len(a)}, {len(b)})")
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--ehyp", default="dist/ehyp")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--ovmf-code", default=None)
    ap.add_argument("--ovmf-vars", default=None)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--work", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--cpu-model", default=None,
                    help="CPU model for both VMMs: skylake-client-v4 | epyc-rome-v3 | x86-64-v3 | host, "
                         "or a comma-separated list to run several models in sequence "
                         "(default: skylake-client-v4, the ehyp default)")
    ap.add_argument("--tap", action="store_true",
                    help="run both VMMs with a TAP NIC inside a fresh user+net namespace "
                         "(unshare -Urn; tap+bridge created there; QEMU -netdev tap, ehyp [network] tap/up); "
                         "netbench/netrx only need AF_PACKET, no DHCP")
    ap.add_argument("--ehyp-env", action="append", default=[], metavar="K=V",
                    help="extra env for the ehyp run (diagnostics), repeatable")
    args = ap.parse_args()
    code, vars_ = args.ovmf_code, args.ovmf_vars
    if not code or not vars_:
        c2, v2 = find_ovmf()
        code = code or c2
        vars_ = vars_ or v2
    if not code or not vars_:
        sys.exit(f"OVMF not found (code={code} vars={vars_})")
    args.ovmf_code, args.ovmf_vars = code, vars_
    models = [m.strip() for m in (args.cpu_model or "").split(",") if m.strip()]
    if not models:
        models = [None]
    for m in models:
        if m is not None and m not in CPU_MODELS:
            sys.exit(f"unknown --cpu-model {m!r} (known: {', '.join(CPU_MODELS)})")
    base_work = args.work
    if len(models) > 1 and args.work:
        args.work = str(pathlib.Path(args.work) / "skylake-client-v4")
    summaries = []
    for i, m in enumerate(models):
        if len(models) > 1:
            if args.work:
                args.work = str(pathlib.Path(base_work) / (m or "skylake-client-v4"))
            else:
                args.work = None
        s = run_model(args, code, vars_, m)
        summaries.append(s)
        args.work = base_work
    if args.out:
        out = summaries[0] if len(summaries) == 1 else {"models": summaries}
        pathlib.Path(args.out).write_text(json.dumps(out, indent=2))
        print("wrote", args.out)


if __name__ == "__main__":
    main()
