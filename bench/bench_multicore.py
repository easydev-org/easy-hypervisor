#!/usr/bin/env python3
"""Multi-vCPU scaling benchmark: (a) cold-start to BENCHREADY vs vCPU count, and (b) an I/O-contention
stress (all vCPUs write to COM1 concurrently = one PIO exit/byte through the shared device model)
to expose serialization on the device mutex.

Uses /opt/vmm/{evm-microvm-bzImage,tick-initramfs.cpio.gz,iostress-initramfs.cpio.gz}.
Set VMMS=ehyp,qemu,firecracker and NCPUS=1,2,4,8.
"""
import os, sys, time, json, subprocess, tempfile, signal

K = "/opt/vmm/evm-microvm-bzImage"
TICK = "/opt/vmm/tick-initramfs.cpio.gz"
IO = "/opt/vmm/iostress-initramfs.cpio.gz"
MEM = 512
CMDLINE = "console=ttyS0 panic=-1"
VMMS = os.environ.get("VMMS", "ehyp,qemu,firecracker").split(",")
NCPUS = [int(x) for x in os.environ.get("NCPUS", "1,2,4,8").split(",")]

def killpg(p):
    try: os.killpg(os.getpgid(p.pid), signal.SIGKILL)
    except Exception:
        try: p.kill()
        except Exception: pass
    try: p.wait(timeout=3)
    except Exception: pass

def wait_marker(path, needle, t0, timeout):
    while time.perf_counter()-t0 < timeout:
        try:
            with open(path,"rb") as f:
                if needle.encode() in f.read(): return time.perf_counter()-t0
        except FileNotFoundError: pass
        time.sleep(0.002)
    return None

def run_stdout(cmd, stdin_open=True):
    kw = dict(stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    if stdin_open: kw["stdin"] = subprocess.PIPE
    return subprocess.Popen(cmd, **kw)

# ---- per-VMM command builders (return Popen + serial-sink path reader) ----
def launch_stdout_vmm(vmm, n, initrd):
    """For qemu/FC/OpenVMM whose serial goes to the pipe: return (proc, read_fn that searches pipe).
    Simpler: direct stdout to a temp file."""
    d = tempfile.mkdtemp(prefix=f"{vmm}{n}-"); log = d+"/s.log"
    if vmm == "qemu":
        cmd = ["/usr/bin/qemu-system-x86_64","-M","microvm,accel=kvm","-cpu","Skylake-Client",
               "-m",str(MEM),"-smp",str(n),"-kernel",K,"-initrd",initrd,"-append",CMDLINE,
               "-serial","file:"+log,"-display","none","-monitor","none","-no-reboot"]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    elif vmm == "firecracker":
        cfg = {"boot-source":{"kernel_image_path":K,"initrd_path":initrd,"boot_args":CMDLINE},
               "drives":[],"machine-config":{"vcpu_count":n,"mem_size_mib":MEM,"smt":False},
               "cpu-config":"/opt/vmm/fc-c3.json"}
        cp = d+"/fc.json"; json.dump(cfg, open(cp,"w"))
        p = subprocess.Popen(["/opt/vmm/firecracker","--no-api","--config-file",cp],
                             stdout=open(log,"w"), stderr=subprocess.STDOUT, start_new_session=True)
    else:  # ehyp
        toml = d+"/m.toml"
        open(toml,"w").write(f'''machine = "microvm"
memory_mib = {MEM}
vcpus = {n}
work_dir = "{d}"
serial_log = "{log}"
kernel = "{K}"
initrd = "{initrd}"
cmdline = "{CMDLINE}"
acpi = true
mptable = true
pit = true
irqchip = "kernel"
smp = true
''')
        p = subprocess.Popen(["/usr/local/bin/ehyp","run","--config",toml],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    return p, log

def cold_start(vmm, n):
    p, log = launch_stdout_vmm(vmm, n, TICK)
    t0 = time.perf_counter()
    ms = wait_marker(log, "BENCHREADY", t0, 15)
    killpg(p)
    return ms*1000 if ms else None

def io_stress(vmm, n):
    p, log = launch_stdout_vmm(vmm, n, IO)
    t0 = time.perf_counter()
    if not wait_marker(log, "BENCHREADY", t0, 20):
        killpg(p); return None
    s = time.perf_counter()
    ms = wait_marker(log, "IOSTRESS done", s, 90)
    killpg(p)
    return ms*1000 if ms else None

def main():
    reps = int(os.environ.get("REPS","3"))
    print(f"# multi-vCPU: cold-start and COM1 I/O-contention (MEM={MEM}MiB)")
    print("## cold start -> BENCHREADY (ms, median of %d)"%reps)
    print("  vcpus | " + " | ".join(f"{v:>14}" for v in VMMS))
    for n in NCPUS:
        row=[]
        for v in VMMS:
            xs=[cold_start(v,n) for _ in range(reps)]
            xs=[x for x in xs if x]
            row.append(f"{sorted(xs)[len(xs)//2]:.0f}" if xs else "FAIL")
        print(f"  {n:5d} | " + " | ".join(f"{c:>14}" for c in row))
    print("## I/O-contention stress: BENCHREADY -> all-vCPU COM1 flood done (ms, median of %d)"%reps)
    print("  vcpus | " + " | ".join(f"{v:>14}" for v in VMMS))
    for n in NCPUS:
        row=[]
        for v in VMMS:
            xs=[io_stress(v,n) for _ in range(reps)]
            xs=[x for x in xs if x]
            row.append(f"{sorted(xs)[len(xs)//2]:.0f}" if xs else "FAIL")
        print(f"  {n:5d} | " + " | ".join(f"{c:>14}" for c in row))

if __name__=="__main__": main()
