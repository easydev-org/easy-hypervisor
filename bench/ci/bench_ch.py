#!/usr/bin/env python3
"""Same-runner benchmark: ehyp vs QEMU vs Cloud Hypervisor on the same Linux guest disk.

Reuses bench/ci/bench_native.py (same guest disk, same 8 virtio devices for ehyp/QEMU, same
metrics parsing). Cloud Hypervisor has no in-process user/slirp NIC (its --net needs a TAP fd
and CAP_NET_ADMIN, which GitHub-hosted runners do not have), so for CH net is not measurable;
CH also has no in-process virtio-gpu / virtio-snd / virtio-input / virtio-serial ports, so only
the blk (iobench) and rng metrics are comparable. CH is started with the SAME guest kernel +
initrd (extracted from the disk ESP) via --kernel/--initramfs, the same raw disk as /dev/vda.

Usage:
  bench_ch.py --disk disk.raw --ehyp dist/ehyp --qemu qemu-system-x86_64 --ch ch-static \
              --kernel vmlinuz --initramfs initrd.cpio.gz --rounds 3
"""
import argparse, json, os, pathlib, shutil, signal, statistics, subprocess, sys, tempfile, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bench_native as bn  # noqa: E402

# Metrics that Cloud Hypervisor can produce on this guest (blk + rng; no net/gpu/snd/serial).
CH_METRICS = [
    "rand_r4k_qd1", "rand_r4k_qd8", "rand_r4k_qd16",
    "seq_r64k_qd1", "rand_r64k_qd8", "rand_r64k_qd16",
    "rand_w4k_qd1", "seq_w64k_qd1", "rng_mib_s",
]


def ch_cmd(ch, work, disk, kernel, initramfs, serial, tap=None):
    cmd = [
        ch,
        "--kernel", str(kernel),
        "--initramfs", str(initramfs),
        "--disk", f"path={disk},image_type=raw",
        "--memory", "size=2048M",
        "--cpus", "boot=1",
        "--rng", "src=/dev/urandom",
        "--balloon", "size=0",
        "--serial", f"file={serial}",
        "--console", "off",
        "--cmdline", "console=ttyS0",
    ]
    if tap:
        # Cloud Hypervisor has no user/slirp NIC; in TAP mode it attaches the same TAP the
        # netns wrapper created (no --tap in CH: it opens the existing interface by name).
        cmd += ["--net", f"tap={tap},mac=52:54:00:12:34:56"]
    return cmd


def run_once(vmm, args, workroot, round_idx):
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
        toml = bn.ehyp_toml(work, disk, args.ovmf_code, work / "vars.fd", vp_c, vp_f, serial, args.cpu_model, tap)
        (work / "machine.toml").write_text(toml)
        cmd = [args.ehyp, "run", "--config", str(work / "machine.toml")]
    elif vmm == "qemu":
        cmd = bn.qemu_cmd(args.qemu, work, disk, args.ovmf_qemu, vp_c, vp_f, serial, args.cpu_model, tap)
    else:
        cmd = ch_cmd(args.ch, work, disk, args.kernel, args.initramfs, serial, tap)
    if tap:
        cmd = bn.tap_wrapper_cmd(cmd, tap)
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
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
    m = bn.parse_metrics(text)
    m["_vmm"] = vmm
    m["_wall_s"] = round(t1 - t0, 1)
    m["_serial_path"] = str(serial)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disk", required=True)
    ap.add_argument("--ehyp", default="dist/ehyp")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--ch", required=True, help="path to the Cloud Hypervisor binary")
    ap.add_argument("--kernel", required=True, help="guest bzImage (extracted from the disk ESP)")
    ap.add_argument("--initramfs", required=True, help="guest initrd (extracted from the disk ESP)")
    ap.add_argument("--ovmf-code", default=None)
    ap.add_argument("--ovmf-vars", default=None)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--work", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--cpu-model", default=None)
    ap.add_argument("--tap", action="store_true",
                    help="attach a TAP NIC (inside unshare -Urn) to all three VMMs, including Cloud Hypervisor")
    args = ap.parse_args()
    code, vars_ = args.ovmf_code, args.ovmf_vars
    if not code or not vars_:
        c2, v2 = bn.find_ovmf()
        code = code or c2
        vars_ = vars_ or v2
    if not code or not vars_:
        sys.exit(f"OVMF not found (code={code} vars={vars_})")
    args.ovmf_code, args.ovmf_vars = code, vars_
    workroot = pathlib.Path(args.work or tempfile.mkdtemp(prefix="bench-ch-"))
    workroot.mkdir(parents=True, exist_ok=True)
    args.ovmf_qemu = bn.combined_ovmf(code, vars_, workroot / "qemu-ovmf.fd")
    print(f"ehyp={args.ehyp} qemu={args.qemu} ch={args.ch} work={workroot}", flush=True)
    vmm_names = ("ehyp", "qemu", "ch")
    results = {v: [] for v in vmm_names}
    for r in range(args.rounds):
        for vmm in vmm_names:
            m = run_once(vmm, args, workroot, r)
            results[vmm].append(m)
            print(f"round {r} {vmm}: done={m.get('_done')} wall={m['_wall_s']}s " +
                  " ".join(f"{k}={m[k]}" for k in bn.METRICS if k in m), flush=True)

    print("\n=== medians (same-runner, interleaved rounds: ehyp / qemu / cloud-hypervisor) ===")
    print(f"{'metric':<16}{'ehyp':>12}{'qemu':>12}{'ch':>12}{'ehyp/qemu':>10}{'ehyp/ch':>9}")
    summary = {"rounds": args.rounds, "vmm": list(vmm_names)}
    for v in vmm_names:
        summary[v] = [{k: val for k, val in m.items() if not k.startswith("_")} for m in results[v]]
    summary["medians"] = {}
    for k in bn.METRICS:
        a = [m[k] for m in results["ehyp"] if k in m]
        b = [m[k] for m in results["qemu"] if k in m]
        c = [m[k] for m in results["ch"] if k in m]
        if not a and not b and not c:
            continue
        ma = statistics.median(a) if a else None
        mb = statistics.median(b) if b else None
        mc = statistics.median(c) if c else None
        row = {"ehyp": ma, "qemu": mb, "ch": mc}
        if ma is not None and mb:
            row["ehyp_qemu"] = round(ma / mb, 3)
        if ma is not None and mc:
            row["ehyp_ch"] = round(ma / mc, 3)
        summary["medians"][k] = row

        def fmt(x):
            return f"{x:>12.1f}" if x is not None else f"{'n/a':>12}"
        rq = f"{row.get('ehyp_qemu', float('nan')):>10.2f}" if "ehyp_qemu" in row else f"{'n/a':>10}"
        rc = f"{row.get('ehyp_ch', float('nan')):>9.2f}" if "ehyp_ch" in row else f"{'n/a':>9}"
        print(f"{k:<16}{fmt(ma)}{fmt(mb)}{fmt(mc)}{rq}{rc}")
    print("\nNote: Cloud Hypervisor (v55) has no in-process user/slirp NIC (needs TAP) and no")
    print("in-process virtio-gpu/snd/input/serial ports, so net/gpu/snd/serial show n/a for CH;")
    print("CH runs with its default CPU model, ehyp/QEMU with Skylake-Client-v4.")
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(summary, indent=2))
        print("wrote", args.out)


if __name__ == "__main__":
    main()
