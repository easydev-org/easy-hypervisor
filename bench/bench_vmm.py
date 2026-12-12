#!/usr/bin/env python3
"""Cold-start microVM benchmark: ehyp vs qemu-microvm vs cloud-hypervisor vs firecracker.

Same guest (vmlinuz + busybox initramfs), same 128 MiB / 1 vCPU, direct-kernel boot.
Metric: wall-clock from just before Popen() to the moment BENCHREADY appears on the
serial console. Also samples host RSS right after BENCHREADY.

Each VMM is run --runs times. Reports min / p50 / p95 / p99 / mean in ms + RSS MiB.
"""
import os, sys, time, subprocess, statistics, json, tempfile, re, signal

K = "/opt/vmm/evm-microvm-bzImage"
I = "/opt/vmm/bench-initramfs.cpio.gz"
MEM = 128
SMP = 1
CMDLINE = "console=ttyS0 panic=-1"
RUNS = int(os.environ.get("RUNS", "20"))
ONLY = os.environ.get("ONLY")  # comma list

def pctl(xs, p):
    if not xs: return float('nan')
    xs = sorted(xs)
    k = (len(xs)-1) * (p/100.0)
    f = int(k); c = min(f+1, len(xs)-1)
    return xs[f] + (xs[c]-xs[f])*(k-f)

def rss_mb(pid):
    """Total resident memory (MiB) of the process GROUP led by `pid`: sum VmRSS across the leader and
    all its descendants. VMMs like OpenVMM run the VM in a child process (`openvmm-vm`), so sampling
    only the leader undercounts badly (16 MB vs the real ~100 MB). Uses /proc/<pid>/stat to walk the
    parent links so it works even if new sessions/threads are used."""
    try:
        # Build pid -> ppid map for all processes once.
        ppid = {}
        for ent in os.listdir("/proc"):
            if not ent.isdigit(): continue
            try:
                with open(f"/proc/{ent}/stat", "rb") as f:
                    data = f.read()
                # stat format: pid (comm) state ppid ...
                rp = data.rfind(b")")
                fields = data[rp+2:].split()
                ppid[int(ent)] = int(fields[1])
            except Exception:
                pass
        # Descendants of `pid`.
        group = {pid}
        changed = True
        while changed:
            changed = False
            for c, pp in ppid.items():
                if pp in group and c not in group:
                    group.add(c); changed = True
        total = 0.0; seen = False
        for c in group:
            try:
                with open(f"/proc/{c}/status") as f:
                    for l in f:
                        if l.startswith("VmRSS:"):
                            total += int(l.split()[1])/1024.0; seen = True
            except Exception:
                pass
        return total if seen else float('nan')
    except Exception:
        return float('nan')

def wait_stream(proc, deadline=10.0, marker=b"BENCHREADY"):
    """Read proc stdout+stderr until marker; return (elapsed_since_caller_t0, rss, output_tail)."""
    # Caller captures t0 just before Popen; we can't get that here, so return marker-relative
    # and let caller subtract. Simpler: caller passes t0. We instead read and timestamp here is
    # post-fork, huge overhead. So this function is only for stdout-based VMMs where the caller
    # times from Popen; we measure delta from a t0 the caller sets on proc object.
    return None

# ---- per-VMM runners: return (launch_fn -> (elapsed_ms, rss)) ----

def run_stdout(cmd, t0, timeout=15.0, cwd=None):
    """Spawn cmd, read combined output until BENCHREADY; elapsed measured from t0 (pre-Popen)."""
    # stdin=PIPE kept open (never written) so REPL-style VMMs (OpenVMM) do not see EOF and stay up.
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd, start_new_session=True)
    rss = float('nan'); hit = None; tail = bytearray()
    import selectors
    sel = selectors.DefaultSelector(); sel.register(p.stdout, selectors.EVENT_READ)
    start = t0
    try:
        while True:
            remaining = timeout - (time.perf_counter() - start)
            if remaining <= 0: break
            for k, _ in sel.select(timeout=min(remaining, 1.0)):
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk: break
                tail += chunk
                if len(tail) > 8000: tail = tail[-8000:]
                if hit is None and b"BENCHREADY" in tail:
                    hit = time.perf_counter() - start
                    rss = rss_mb(p.pid)
    finally:
        try: sel.close()
        except Exception: pass
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except Exception:
            try: p.kill()
            except Exception: pass
        try: p.wait(timeout=3)
        except Exception: pass
    return (hit*1000.0 if hit is not None else float('nan')), rss

def run_serial_log(cmd, t0, logpath, timeout=15.0):
    """For ehyp: spawn, then tail logpath until BENCHREADY, timing from t0 (pre-Popen)."""
    try: os.unlink(logpath)
    except FileNotFoundError: pass
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rss = float('nan'); hit = None; pos = 0
    start = t0
    try:
        while True:
            remaining = timeout - (time.perf_counter() - start)
            if remaining <= 0: break
            time.sleep(0.001)
            try:
                with open(logpath, "rb") as f:
                    f.seek(pos); data = f.read()
                    if data:
                        pos += len(data)
                        if hit is None and b"BENCHREADY" in data:
                            hit = time.perf_counter() - start
                            rss = rss_mb(p.pid)
            except FileNotFoundError:
                pass
            if hit is not None:
                break
    finally:
        try: p.kill(); p.wait(timeout=3)
        except Exception: pass
    return (hit*1000.0 if hit is not None else float('nan')), rss

# ---- command builders ----

QEMU = ["/usr/bin/qemu-system-x86_64","-M","microvm,accel=kvm","-cpu","Skylake-Client","-m",str(MEM),"-smp",str(SMP),
        "-kernel",K,"-initrd",I,"-append",CMDLINE,"-serial","stdio","-monitor","none","-display","none","-no-reboot"]

CH = ["/opt/vmm/cloud-hypervisor","--kernel",K,"--initramfs",I,"--cmdline",CMDLINE,
      "--cpus",f"boot={SMP}","--memory",f"size={MEM}M","--serial","tty","--console","off"]

def fc_cmd():
    cfg = {
        "boot-source": {"kernel_image_path": K, "initrd_path": I, "boot_args": CMDLINE},
        "drives": [],
        "machine-config": {"vcpu_count": SMP, "mem_size_mib": MEM, "smt": False},
        "cpu-config": "/opt/vmm/fc-c3.json",
    }
    fd, path = tempfile.mkstemp(suffix=".json", prefix="fc-")
    with os.fdopen(fd, "w") as f: json.dump(cfg, f)
    return ["/opt/vmm/firecracker","--no-api","--config-file",path]

def openvmm_cmd():
    return ["/opt/vmm/openvmm","--hv","-p",str(SMP),"-m",f"{MEM}M","-k",K,"-r",I,"-c",CMDLINE,"--com1","stderr"]

def ehyp_cmd():
    d = tempfile.mkdtemp(prefix="ehbench-")
    log = os.path.join(d, "console.log")
    toml = os.path.join(d, "m.toml")
    with open(toml, "w") as f:
        f.write(f'''machine = "microvm"
memory_mib = {MEM}
vcpus = {SMP}
work_dir = "{d}"
serial_log = "{log}"
kernel = "{K}"
initrd = "{I}"
cmdline = "{CMDLINE}"
acpi = true
mptable = true
pit = true
irqchip = "kernel"
smp = false
''')
    return ["/usr/local/bin/ehyp","run","--config",toml], log

def bench(name, kind, builder, runs):
    res, rsss = [], []
    for _ in range(runs):
        if kind == "stdout":
            cmd = builder()
            t0 = time.perf_counter()
            ms, rss = run_stdout(cmd, t0)
        else:
            cmd, log = builder()
            t0 = time.perf_counter()
            ms, rss = run_serial_log(cmd, t0, log)
        if ms == ms:  # not NaN
            res.append(ms); rsss.append(rss)
        else:
            print(f"  [{name}] run MISSED marker", file=sys.stderr)
    if not res:
        print(f"  [{name}] NO SUCCESSFUL RUNS", file=sys.stderr); return None
    return {
        "name": name, "runs": len(res),
        "min": min(res), "mean": statistics.mean(res),
        "p50": pctl(res,50), "p95": pctl(res,95), "p99": pctl(res,99), "max": max(res),
        "rss_mb": statistics.mean([r for r in rsss if r==r]) if any(r==r for r in rsss) else float('nan'),
    }

def main():
    cases = [
        ("qemu-microvm", "stdout", lambda: QEMU),
        ("cloud-hypervisor", "stdout", lambda: CH),
        ("firecracker", "stdout", fc_cmd),
        ("ehyp-microvm", "serial", ehyp_cmd),
        ("openvmm", "stdout", openvmm_cmd),
    ]
    if ONLY:
        want = set(x.strip() for x in ONLY.split(","))
        cases = [c for c in cases if c[0] in want]
    out = []
    print(f"# cold-start benchmark, {RUNS} runs each, guest={MEM}MiB/{SMP}vcpu, direct-kernel")
    print(f"# {'vmm':<18} {'p50':>8} {'p95':>8} {'p99':>8} {'mean':>8} {'min':>8} {'rss_MB':>8}")
    for name, kind, builder in cases:
        r = bench(name, kind, builder, RUNS)
        if r: out.append(r)
    print()
    for r in out:
        print(f"  {r['name']:<18} {r['p50']:8.1f} {r['p95']:8.1f} {r['p99']:8.1f} {r['mean']:8.1f} {r['min']:8.1f} {r['rss_mb']:8.1f}")
    with open("/opt/vmm/bench-results.json","w") as f:
        json.dump(out, f, indent=2)
    print("\nwrote /opt/vmm/bench-results.json")

if __name__ == "__main__":
    main()
