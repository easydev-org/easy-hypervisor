#!/usr/bin/env python3
"""Orchestration for a controllable macOS-26 Intel runner (gha-runner/orchestrate.yml).

Spawns a child runner on `macos-26-intel` (driven by the ghactrl agent) and runs HVF checks on it:
  - probe: host info + `hv_vm_create` / `hv_vcpu_create` / `hv_vcpu_run` (blocking)
  - base : build ehyp from the feat/aarch64 branch, codesign, fetch guest assets, run the base
           smoke (scripts/hvf-smoke.sh) with a hard wall-clock bound.
"""
import asyncio

from gharunner import AsyncOrchestrator
from gharunner.plan import Plan, Task, Job

REPO_TGZ = "https://codeload.github.com/easydev-org/easy-hypervisor/tar.gz/refs/heads/feat/aarch64"
GUEST_TGZ = "https://codeload.github.com/easydev-org/easy-hypervisor/tar.gz/refs/heads/ci/hvf-guest"

PROBE = r"""
set -euo pipefail
sw_vers
uname -a
echo "kern.hv_support=$(sysctl -n kern.hv_support 2>&1 || true)"
cat > probe.c <<'C_EOF'
#include <Hypervisor/hv.h>
#include <stdio.h>
int main(void) {
    hv_return_t r = hv_vm_create(HV_VM_DEFAULT);
    printf("PROBE hv_vm_create=%d (0x%08x)\n", (int)r, (unsigned)r);
    fflush(stdout);
    if (r != HV_SUCCESS) return 1;
    hv_vcpuid_t vcpu;
    hv_return_t rv = hv_vcpu_create(&vcpu, HV_VCPU_DEFAULT);
    printf("PROBE hv_vcpu_create=%d (0x%08x)\n", (int)rv, (unsigned)rv);
    fflush(stdout);
    if (rv != HV_SUCCESS) return 1;
    rv = hv_vcpu_run(vcpu);
    printf("PROBE hv_vcpu_run=%d (0x%08x)\n", (int)rv, (unsigned)rv);
    fflush(stdout);
    hv_vcpu_destroy(vcpu);
    hv_vm_destroy();
    return 0;
}
C_EOF
cat > ent.plist <<'P_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.hypervisor</key><true/></dict></plist>
P_EOF
clang -O0 -o probe probe.c -framework Hypervisor
codesign -s - --entitlements ent.plist -f probe
./probe > probe.out 2>&1 </dev/null &
pid=$!
deadline=$((SECONDS + 20))
while kill -0 "$pid" 2>/dev/null && [ "$SECONDS" -lt "$deadline" ]; do sleep 1; done
if kill -0 "$pid" 2>/dev/null; then
  echo "PROBE TIMEOUT (20s): hv_vcpu_run did not return"
  kill -9 "$pid" 2>/dev/null || true
  cat probe.out || true
  exit 1
fi
wait "$pid" || true
cat probe.out || true
echo "PROBE DONE"
"""

BASE = r"""
set -euo pipefail
echo "== downloading source + guest assets"
curl -fsSL --retry 3 -o src.tgz "REPO_TGZ_URL"
rm -rf src && mkdir src && tar -xzf src.tgz -C src --strip-components=1
curl -fsSL --retry 3 -o guest.tgz "GUEST_TGZ_URL"
rm -rf guest && mkdir guest && tar -xzf guest.tgz -C guest --strip-components=1
cd src
echo "== cargo build"
cargo build --release -p easy-hypervisor-cli --locked 2>&1 | tail -5
cat > ent.plist <<'P_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.hypervisor</key><true/></dict></plist>
P_EOF
codesign -s - --entitlements ent.plist -f target/release/ehyp
wd="$PWD/run-base"
mkdir -p "$wd/work"
cat > "$wd/m.toml" <<EOF
machine = "microvm"
hypervisor = "hvf"
memory_mib = 256
vcpus = 1
mptable = true
pit = true
irqchip = "kernel"
work_dir = "$wd/work"
serial_log = "$wd/serial.log"
kernel = "$PWD/../guest/microvm-bzImage"
initrd = "$PWD/../guest/initrd.cpio.gz"
cmdline = "console=ttyS0 quiet"
EOF
bash scripts/hvf-smoke.sh "$wd/m.toml" "$wd" "EHYP_SMOKE_OK" "" 180 > smoke.out 2>&1 </dev/null &
spid=$!
deadline=$((SECONDS + 300))
while kill -0 "$spid" 2>/dev/null && [ "$SECONDS" -lt "$deadline" ]; do sleep 2; done
if kill -0 "$spid" 2>/dev/null; then
  echo "SMOKE WATCHDOG: script did not return in 300s"
  kill -9 "$spid" 2>/dev/null || true
  rc=124
else
  wait "$spid"; rc=$?
fi
cat smoke.out || true
echo "--- run.out ---"; tail -20 "$wd/run.out" 2>/dev/null || true
echo "--- run.err ---"; tail -20 "$wd/run.err" 2>/dev/null || true
echo "--- serial ---"; head -c 2000000 "$wd/serial.log" 2>/dev/null | tr -d '\000' | tail -20 || true
echo "SMOKE RC=$rc"
exit $rc
""".replace("REPO_TGZ_URL", REPO_TGZ).replace("GUEST_TGZ_URL", GUEST_TGZ)


def build_plan() -> Plan:
    p = Plan()
    p.add(Task("hvf-probe", os="macos-26-intel", jobs=(
        Job("probe", kind="shell", shell=PROBE, timeout=300),
    )))
    p.add(Task("hvf-base", os="macos-26-intel", jobs=(
        Job("base", kind="shell", shell=BASE, timeout=2400),
    )))
    p.preset("all", ["hvf-probe", "hvf-base"])
    return p


async def main() -> int:
    plan = build_plan()
    async with AsyncOrchestrator.from_env() as o:
        results = await plan.run(o)
    ok = True
    for name, tr in results.items():
        state = "SKIPPED" if tr.skipped else ("ok" if tr.ok else "FAILED")
        print(f"  {name:12s} {state} {tr.error[:200]}")
        ok = ok and tr.ok
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
