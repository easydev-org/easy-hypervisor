#!/usr/bin/env python3
"""Snapshot-restore cold-start: how long from "load a memory snapshot" to "guest executing again".

Method (same guest for all VMMs — a busybox initramfs that prints BENCHREADY then TICK <n> every
~100ms to /dev/kmsg, so a restored guest is proven live by its NEXT tick):
  1. boot a VM, let it run into steady state (~30 ticks),
  2. pause + snapshot (CPU + RAM) to files,
  3. start a FRESH process that loads the snapshot (no re-boot),
  4. time from just before that process launch to the first NEW tick in its serial output.

Per-VMM snapshot/restore:
  - firecracker : PUT /snapshot/create (Full) then a new fc with PUT /snapshot/load (resume_vm=true)
  - ehyp        : daemon POST snapshot (in-process) ; restore is in-process too (documented caveat)
  - qemu        : QMP stop + migrate file:/...  then a new qemu -incoming file:/...
Runs N times, prints p50/p99 ms.
"""
import os, sys, time, json, subprocess, socket, tempfile, statistics, signal

K = "/opt/vmm/evm-microvm-bzImage"
I = "/opt/vmm/tick-initramfs.cpio.gz"
MEM = 128
CMDLINE = "console=ttyS0 panic=-1"
RUNS = int(os.environ.get("RUNS", "10"))
ONLY = os.environ.get("ONLY")

def pctl(xs, p):
    xs = sorted(xs)
    if not xs: return float('nan')
    k = (len(xs)-1)*p/100.0; f=int(k); c=min(f+1,len(xs)-1)
    return xs[f]+(xs[c]-xs[f])*(k-f)

def count_lines(path, needle):
    try:
        with open(path, "rb") as f: return f.read().count(needle.encode())
    except FileNotFoundError: return 0

def wait_count(path, needle, n, timeout):
    t0 = time.perf_counter()
    while time.perf_counter()-t0 < timeout:
        if count_lines(path, needle) >= n: return time.perf_counter()-t0
        time.sleep(0.002)
    return None

def killpg(p):
    try: os.killpg(os.getpgid(p.pid), signal.SIGKILL)
    except Exception:
        try: p.kill()
        except Exception: pass
    try: p.wait(timeout=3)
    except Exception: pass

# ---------- firecracker ----------
def fc_bench(runs):
    res=[]
    for _ in range(runs):
        d=tempfile.mkdtemp(prefix="fcs-"); sock=d+"/api.sock"; out=d+"/out.log"
        snap=d+"/snap"; mem=d+"/mem"
        env=dict(os.environ)
        p=subprocess.Popen(["/opt/vmm/firecracker","--api-sock",sock],stdout=open(out,"w"),
                           stderr=subprocess.STDOUT,start_new_session=True)
        def api(method,path,body=None):
            import http.client
            class UConn(http.client.HTTPConnection):
                def __init__(s): super().__init__("localhost")
                def connect(s):
                    s.sock=socket.socket(socket.AF_UNIX); s.sock.connect(sock)
            c=UConn(); h={"Content-Type":"application/json"}
            c.request(method,path,body=json.dumps(body) if body is not None else None,headers=h)
            try: r=c.getresponse(); r.read()
            except Exception: pass
        # wait api
        for _ in range(200):
            if os.path.exists(sock): break
            time.sleep(0.01)
        api("PUT","/boot-source",{"kernel_image_path":K,"initrd_path":I,"boot_args":CMDLINE})
        api("PUT","/machine-config",{"vcpu_count":1,"mem_size_mib":MEM})
        # serial to file
        api("PUT","/serial",{"Serial":{"mode":"File","path":out}}) if False else None
        # FC default serial is stdout; we directed stdout to out
        api("PUT","/actions",{"action_type":"InstanceStart"})
        wait_count(out,"TICK",30,10)
        api("PATCH","/vm",{"state":"Paused"})
        api("PUT","/snapshot/create",{"snapshot_type":"Full","snapshot_path":snap,"mem_file_path":mem})
        killpg(p)
        # ----- restore into fresh process, time to first NEW tick -----
        out2=d+"/out2.log"
        t0=time.perf_counter()
        p2=subprocess.Popen(["/opt/vmm/firecracker","--api-sock",sock+"2"],stdout=open(out2,"w"),
                            stderr=subprocess.STDOUT,start_new_session=True)
        sock=d+"/api.sock"+"2"
        for _ in range(200):
            if os.path.exists(sock): break
            time.sleep(0.005)
        api("PUT","/snapshot/load",{"snapshot_path":snap,
            "mem_backend":{"backend_path":mem,"backend_type":"File"},"resume_vm":True})
        # time to first tick in out2
        while time.perf_counter()-t0 < 10:
            if count_lines(out2,"TICK")>=1: break
            time.sleep(0.001)
        dt=(time.perf_counter()-t0)*1000
        res.append(dt); killpg(p2)
    return res

# ---------- qemu ----------
def qm_qmp(sock, cmds):
    s=socket.socket(socket.AF_UNIX); s.connect(sock); time.sleep(0.1)
    try: s.recv(65536)
    except Exception: pass
    out=b""
    for c in cmds:
        s.sendall((json.dumps(c)+"\r\n").encode()); time.sleep(0.1)
        try: out+=s.recv(65536)
        except Exception: pass
    s.close(); return out

def qemu_bench(runs):
    res=[]
    for _ in range(runs):
        d=tempfile.mkdtemp(prefix="qms-"); sock=d+"/qm.sock"; out=d+"/out.log"; st=d+"/state"
        base=["/usr/bin/qemu-system-x86_64","-M","microvm,accel=kvm","-cpu","Skylake-Client",
              "-m",str(MEM),"-smp","1","-kernel",K,"-initrd",I,"-append",CMDLINE,
              "-display","none","-monitor","none"]
        p=subprocess.Popen(base+["-serial","file:"+out,"-qmp","unix:"+sock+",server,nowait"],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        for _ in range(400):
            if os.path.exists(sock): break
            time.sleep(0.005)
        wait_count(out,"TICK",30,10)
        qm_qmp(sock,[{"execute":"qmp_capabilities"},{"execute":"stop"},
                     {"execute":"migrate","arguments":{"uri":"file:"+st}}])
        # Wait for migration to actually COMPLETE (query-migrate status), not just file existence —
        # a truncated migration file fails restore with "Section footer error".
        for _ in range(600):
            r=qm_qmp(sock,[{"execute":"query-migrate"}])
            if b'"status": "completed"' in r or b'"completed"' in r: break
            if b'"status": "failed"' in r: break
            time.sleep(0.02)
        time.sleep(0.3)
        killpg(p)
        out2=d+"/out2.log"
        t0=time.perf_counter()
        p2=subprocess.Popen(base+["-serial","file:"+out2,"-incoming","file:"+st],
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        while time.perf_counter()-t0 < 10:
            if count_lines(out2,"TICK")>=1: break
            time.sleep(0.001)
        dt=(time.perf_counter()-t0)*1000
        res.append(dt); killpg(p2)
    return res

def ehyp_bench(runs):
    """ehyp snapshot/restore is in-process (the daemon keeps the VM; snapshot pauses, restore
    reloads state on the run thread). We measure restore-call -> next NEW tick, which is the
    closest analogue to "load a snapshot and resume". Caveat: not a fresh-process restore."""
    res=[]
    for _ in range(runs):
        d=tempfile.mkdtemp(prefix="ehs-"); log=d+"/c.log"; snap=d+"/s.snap"; port=9900+ (os.getpid()%50)
        toml=d+"/m.toml"
        open(toml,"w").write(f'''machine = "microvm"
memory_mib = {MEM}
vcpus = 1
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
        p=subprocess.Popen(["/usr/local/bin/ehyp","serve","--config",toml,
                            "--listen",f"127.0.0.1:{port}"],
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,start_new_session=True)
        wait_count(log,"TICK",30,10)
        def api(cmd,body):
            import http.client
            c=http.client.HTTPConnection("127.0.0.1",port); 
            c.request("POST","/api/command",body=json.dumps(body),headers={"Content-Type":"application/json"})
            try: c.getresponse().read()
            except Exception: pass
        api("snapshot",{"command":"snapshot","path":snap})
        time.sleep(0.3)
        a=count_lines(log,"TICK")
        t0=time.perf_counter()
        api("restore",{"command":"restore","path":snap})
        while time.perf_counter()-t0 < 10:
            if count_lines(log,"TICK") > a: break
            time.sleep(0.001)
        dt=(time.perf_counter()-t0)*1000
        res.append(dt); killpg(p)
    return res

def main():
    cases=[]
    if not ONLY or "firecracker" in ONLY: cases.append(("firecracker",fc_bench))
    if not ONLY or "ehyp" in ONLY: cases.append(("ehyp(inproc)",ehyp_bench))
    if not ONLY or "qemu" in ONLY: cases.append(("qemu",qemu_bench))
    print(f"# snapshot-restore: launch loaded snapshot -> first guest tick ({RUNS} runs, {MEM}MiB)")
    for name,fn in cases:
        try:
            r=fn(RUNS)
        except Exception as e:
            print(f"  {name}: ERROR {e}"); continue
        if r:
            print(f"  {name:14} n={len(r):2d} p50={pctl(r,50):.0f}ms p99={pctl(r,99):.0f}ms min={min(r):.0f}ms")
        else:
            print(f"  {name}: NO DATA")

if __name__=="__main__": main()
