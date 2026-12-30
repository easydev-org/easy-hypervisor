# Develop.md — easy-hypervisor（`feat/aarch64` 分支）开发者指南

> 更新时间：2026-12-29 01:52 UTC
> 分支：`feat/aarch64`，最新提交 `0936a7f`（已推送到 `origin`；本文件随后以 `08b8c43` 加入）。
> 本文件写给该仓库/分支的开发者：说明仓库现状、目标、各阶段进度、当前阻塞/在调问题、如何本地复现与验证、以及下一步建议。

## 1. 仓库与分支情况

- 仓库：`https://github.com/easydev-org/easy-hypervisor.git`
- 工作副本：`/root/work/ch-src`（分支 `feat/aarch64`，工作区干净，所有代码已提交并推送）。
- 推送认证：`GIT_ASKPASS=/tmp/askpass.sh`（由 `gh auth token` 生成，`/tmp` 被清理后需重新生成），并设置
  `https_proxy/http_proxy=http://mihomo.infra.svc.cluster.local:7890`；`/tmp` 若被清理需重建。
- 最新提交序列（`git log --oneline -20` 节选）：
  - `0936a7f` P4 x86 TCG: no leaf 0xD + keep XSAVE/OSXSAVE/AVX clear, XCR0 stays 0（best-known state）
  - `ff298ee` P4 x86 TCG: consistent XSAVE CPUID (0xD x87|SSE, no AVX) + clamp XCR0, prefetch (0F 18/0F 0D) NOPs
  - `030fc51` ci(hvf): fetch ci/hvf-guest as a codeload tarball (bounded curl)
  - `ca07844` ci(hvf): portable base64 + GIT_TERMINAL_PROMPT=0 for ci/hvf-guest fetch
  - `087758d` ci(hvf): no GNU timeout on macOS; bound the ci/hvf-guest fetch with git lowSpeed settings
  - `508aa9a` ci(hvf): replace actions/checkout of ci/hvf-guest with retrying git fetch
  - `469f2ae` hvf: bound hv_vcpu_run_until with a 5ms VMX-preemption-timer deadline (fallback forever), handle EXIT_VMX_PREEMPT
  - `ff6f493` docs: record P4 x86_64 guest TCG status
  - `e9f3d5a` P4 x86 TCG: VEX prefix decode + BMI1/BMI2/RORX
  - `4b14f78` P4 x86 TCG: clean diagnostics/warnings
  - `95d3946` P4 x86 TCG: long-mode 5-word interrupt frame + IRETQ, x87 fninit/XSAVE/XGETBV, POPCNT/TZCNT/LZCNT, BSF/BSR width fix, CMPXCHG16B
  - `abef1f6` P4 x86 TCG: fix shift opcode map (SAL/SAR), SHLD/SHRD, 64-bit TEST imm32, LTR/SLDT group, CMPXCHG8B/16B
  - `4527816` P4: x86_64 guest TCG interpreter (cpu/exec/machine) behind the hv seam; 9 unit tests
  - `ae23130` / `e5552bd` P4 前置（guest ISA != host ISA 的运行时分发、x86 boot/machine 放宽到非 x86 宿主编译）
  - 更早：P0 三 OS 编译（`8dfcce0`）、P1 x86_64 宿主 TCG 跑 arm64 guest（`3b59f99`…`1f5e504`）、P2 AArch64 ACPI/UEFI/GTFI/GICv3+ITS/PCIe（`916ad55`…`1954989`）、P5 arm64 宿主 TCG emitter（`1b89c9d`、`3715024`）

## 2. 目标与范围（Round 37）

`docs/remaining-work.md` 的 Round 37 定义了三 OS（Linux / Windows / macOS）× 双端模拟（x86_64 / aarch64）路线图，
并做过两次调整：

- **不做 aarch64 macOS VM**（不做 HVF-arm）；arm64 guest 主目标为 **Windows on Arm 11 LTSC**。
- **HVF 仅保留 HVF-x86 可选后端**（macOS x86_64 guest）。
- 不做 riscv；**禁止 PS/2（i8042）键盘**，键盘只走 xHCI USB HID。
- **不调用/复制 QEMU 代码**（只借鉴算法与结构）。

组合矩阵：

| guest \ host | x86_64 Linux | x86_64 Windows | x86_64 macOS(Intel) | aarch64 Linux |
|---|---|---|---|---|
| x86_64 | KVM（已有） | WHPX（已有） | HVF-x86（可选，P2.5） | **TCG-x86（P4，新增）** |
| aarch64 | TCG-arm（已有 x86-64 JIT；P1 开放 CLI） | TCG-arm | TCG-arm | KVM（已有） |

阶段计划：

- **P0** 三 OS 编译（Linux/Windows/macOS 均可编）— 已完成。
- **P1** x86_64 宿主 TCG 跑 arm64 guest（CLI 打开 TCG-arm）— 已完成。
- **P2** AArch64 机器完整化：ACPI/UEFI/GTFI/GICv3+ITS/PCIe、Windows on Arm 11 LTSC 设备前置 — 设备/固件已完成；**WoA 11 LTSC 实测被资产阻塞**。
- **HVF-x86（别名 P2.5）** HVF 后端 + macOS CI `hv-hvf-boot.yml` — 代码完成、本地 `cargo check` 过，**CI 上 HVF smoke 一步尚未通过**（见 §4）。
- **P4** x86_64 guest 的纯 Rust TCG 解释器 — 进行中（能启动 Linux 7.3.7 bzImage 到内核 initcalls，见 §4）。
- **P5** arm64 宿主 TCG emitter（`jit_arm64.rs`）— 已完成并验证（见 §3）。
- **P3 WoA 11 LTSC** — 无 Windows 11 Arm64 ISO/VHDX + virtio-win ISO 资产，阻塞，需用户提供或授权下载。

## 3. 已完成阶段说明（细节见 `docs/remaining-work.md`）

### P0 / P1
- 三 OS 编译、x86_64 宿主 TCG 跑 arm64 guest（CLI `--machine virt` / `arch=aarch64` 选 `TcgAarch64`）。
- 新增 `crates/easy-hypervisor-vmm/src/arch/aarch64/tcg/{bus,cpu/,gic,jit,psci,softfloat,trans,machine}.rs`。

### P2（AArch64 机器）
- `qemu virt` 兼容：GICv2+GICv2m 或 GICv3+ITS（`arm_gic = "v3"`），PCIe ECAM @0x40_1000_0000。
- ACPI 表放 RAM 顶保留区（`ACPI_SIZE=0x20_0000`）；UEFI 路径使用 fw_cfg table-loader；UEFI CODE/VARS 各 64 MiB pflash；BSP EL1h PC=0 x0=DTB；DTB 在 RAM 基址 `0x4000_0000`。
- arm PCIe DSDT `PCI0._CCA=1`；IORT RC rev1/64-bit；virtio-net-pci modern-only；virtio-gpu `process_control` 以 `ready` 判定。
- 关键设计记录见 `docs/remaining-work.md` Round 37 的 P2 小节。

### P5（arm64 宿主 TCG emitter）— 完成
- `arch/aarch64/tcg/jit_arm64.rs`（1215 行）+ 与 x86-64 emitter 共用的 `trans.rs`（1613 行）。
- 逻辑寄存器映射到 AArch64 物理寄存器，x16/x17 scratch；x86 风格 `CC_B`→`COND_HS`、`CC_AE`→`COND_LO`；`setc_flag(r, sub)` 钩子。
- 验证（在 arm64 宿主/`qemu-aarch64` 上通过）：`jit_arm64` 11 单测；`jit_check`；`jit_fuzz --ignored`（40000+60000 随机指令零差异）；`jit_step_diff` 50k/300k；`jit_kernel_diff` 100k 全过。
- 本地运行 ARM64 单测：`export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc`，`qemu-aarch64 -L /usr/aarch64-linux-gnu <test-bin> --test-threads=1`。

## 4. 进行中的工作（重点）

### 4.1 HVF-x86 后端 + macOS CI（`hv-hvf-boot.yml`）

- 代码：`crates/easy-hypervisor-vmm/src/hv_hvf.rs`（3270 行）。设计要点：不用 `HV_VM_ACCEL_APIC`（用户态 LAPIC + PIC/IOAPIC/PIT）；`hv_vcpu_create` owner-thread 懒创建；host TSC 用 `rdtsc`；`#[link(name="Hypervisor", kind="framework")]`；`ehyp` 需 codesign entitlement `com.apple.security.hypervisor`。
- 5 ms deadline 修复（`469f2ae`）：`hv_vcpu_run_until(v, host_deadline_after_ns(5_000_000))`（VMX preemption timer；失败回退 `HV_DEADLINE_FOREVER`），`EXIT_VMX_PREEMPT=52` 与 `EXIT_NMI_WINDOW|EXIT_EXT_INTR` 一起返回 `Exit::Yield`。目的：避免永久 VM-entry 导致 vCPU 线程不可杀、runner 失联。
- CI 脚本修复：macOS 无 GNU `timeout`、无 `base64 -w0`、`actions/checkout`/`git fetch` 拉 `ci/hvf-guest` 分支曾卡死。最新方案（`030fc51`）：用 `curl` 从 codeload 下载 `ci/hvf-guest` tarball 并解压到 `guest/`，带 `--max-time`/重试；已在本地验证 codeload URL 返回 HTTP 200 且 tarball 约 15.8 MB。
- **状态（截至 01:52 UTC）**：
  - 最新 run `52428418594`（`0936a7f`）刚入队/进行中（prep 成功）。
  - 之前 run `52426489668`（`ff298ee`）prep 成功、release build 与 codesign 成功，但 `fetch guest assets` 步骤在 01:50 前一直 `in_progress`（此时脚本还是 git fetch 版本），随后可能因 runner 失联失败/取消。
  - 此前 run `52405929699`、`52424814407` 均以 runner lost communication/取消告终，说明 **macOS runner 上的 fetch 步骤/该 job 仍不稳定**。接手第一件事：确认 `030fc51` 的 codeload 版 fetch 是否让 job 越过第 9 步进入 base smoke；若 job 整体仍 `lost communication`，考虑（a）在 macOS job 里直接用 `run` 脚本下载并 `tar`，不要依赖 `actions/checkout` 的二次 fetch；（b）加 `ulimit`/内存限制或缩短单步时间；（c）把 fetch 与 smoke 拆开、用 `curl` 低并发。
  - 全程**尚无任何 HVF smoke 步骤成功通过**（base/SMP/disk/snap 都还没跑到 PASS）。
- 调试手段：`EHYP_HVF_TRACE=1` 会输出 `[hvf-exit]/[hvf-ept]/[hvf-cr]/[hvf-io]/[hvf-cpuid]/[hvf-msr]/[hvf-hlt]` 轨迹；`scripts/hvf-smoke.sh` 不对进程 `wait`（避免 stdout 管道被卡住的 vCPU 线程占用）；`scripts/hvf-snapshot.sh` 做快照跨进程恢复。
- 本地无 macOS，只能 `cargo check`（通过）和推送 CI 验证。

### 4.2 P4 x86_64 guest TCG 解释器

- 代码（均为纯 Rust，零拷贝共享 `GuestMemoryMmap`，设备通过 `Exit::Io`/PIO/MMIO 交给共享 `Devices`）：
  - `crates/easy-hypervisor-vmm/src/arch/x86_64/tcg/mod.rs`（247 行，含 9 个单测）
  - `.../tcg/cpu.rs`（1365 行：实/保护/长模式、4 级/PAE/32 位分页、异常/中断、MSR/CPUID、用户态 xAPIC 复用 `platform/lapic.rs`）
  - `.../tcg/exec.rs`（2731 行：解释器与指令实现）
  - `.../tcg/machine.rs`（608 行：`TcgX86`/`TcgX86Vm`/`TcgX86Vcpu` 实现 `hv` trait；`default_host_cpuid()`）
  - `lib.rs::open_hypervisor`：`hypervisor=tcg` 时，若 `machine==Virt || arch==Aarch64` 用 `TcgAarch64`，否则用 `TcgX86`。
- 已覆盖指令（摘要）：MOV/ALU/shift/rotate/IMUL/MUL/DIV/IDIV/CMOVcc/SETcc/MOVZX/MOVSX/MOVSXD/LEA/string(REP MOVS/STOS/LODS/SCAS/CMPS/INS/OUTS)/IN/OUT/stack/CALL/RET/RETFQ/IRETQ/INT/SYSCALL/SYSRET/SYSENTER/CPUID/RDTSC/RDTSCP/RDMSR/WRMSR/CR 访问/LGDT/LIDT/LTR/LLDT/SLDT/CLTS/HLT/CLI/STI/x87 FNINIT/FXSAVE/XRSTOR/XGETBV/XSETBV/SHLD/SHRD/BT/BTS/BTR/BTC/BSF/BSR/POPCNT/TZCNT/LZCNT/XADD/CMPXCHG/CMPXCHG8B/16B/VEX+BMI1/BMI2/RORX（ANDN/BLSR/BLSMSK/BLSI/BZHI/PEXT/PDEP/MULX/SHLX/SARX/SHRX/BEXTR）/最小 SSE/MOVD/PREFETCH(0F 18)/PREFETCHW(0F 0D)（新增于 `ff298ee`）。
- 已修关键 bug（按时间）：RIP 相对寻址带立即数须用整条指令结束 RIP（`riprel` 延迟解析）、描述符 L/DB/G 位布局、`retfq` 需加载 CS、字节寄存器 AL..BL/AH..BH 与 REX 别名、GDT/IDT 基址为线性地址、`0F 01` 分支吞 LGDT/LIDT、shift 操作码表(/4 SHL /5 SHR /6 SAL /7 SAR)、64 位 TEST 立即数只编码 imm32、BSF/BSR 32 位位宽、`0F 00` 组 LTR/SLDT、长模式中断帧必须压入 SS:RSP 五字、`CMPXCHG8B/16B`、`POPCNT/TZCNT/LZCNT`、x87 FNINIT + XSAVE/XGETBV。
- **当前实测结果（重要）**：
  - 7.3.7 内核（`ci/hvf-guest` 分支的 `microvm-bzImage`，7.3.7；本地 `/tmp/hvfguest/microvm-bzImage`，注意 `/tmp` 可能被清理）：`ehyp run`（machine=microvm, hypervisor=tcg, cmdline `console=ttyS0 earlyprintk=serial,0x3f8 acpi=off nokaslr`）能解压、进 64 位入口、打印约 8s 完整内核日志到 `smpboot: Total of 1 processors activated`。
  - 在有 `PREFETCH` 支持 + 某次 CPUID 配置下，**曾越过 kthread 一直跑到 initcalls**（`smp: Brought up 1 node, 1 CPU` → `do_initcalls` → `watchdog_dev_init` → `x86/mm` → `NET: Registered PF_INET`…），随后停在 `pick_task_rt+0x69` 的 WARN（空 RT 运行队列）和 `__alloc_skb+0x1fa` 的 `0F 18 08`（当时 PREFETCH 未实现，已补）。
  - **但当前 best-known 配置 `0936a7f`（无 leaf 0xD、无 XSAVE/OSXSAVE/AVX、XCR0=0）反复在 `smpboot: SMP disabled` 之后又回到 `kthread` 的 NULL 解引用**（`kthread+0x111` 读 `current->stack == 0`，`0xffffffff812656a5` `cmp qword [rax],0x57ac6e9d`）。也就是说 XSAVE 与 task->stack 的关系测量结果不稳定：需要继续定位。
- 已确认的根因线索（供接手）：
  1. 用 QEMU gdbstub（`-machine microvm,accel=tcg -cpu qemu64 -kernel /tmp/hvfguest/microvm-bzImage -append "console=ttyS0 quiet acpi=off nokaslr" -gdb tcp::<port> -S`）在 `0xffffffff8123c13f`（`arch_dup_task_struct` 里 `memset(rdi, 0, rdx)` 的调用点）对照：
     - `qemu64`：`rdx=0x200`（512 B FXSAVE），`rdi = [rbx+0xd10]+0x40 = rbx+0xd80`，`rbx` 为 task_struct（0xf80 字节）。
     - TCG 在宣告 leaf 0xD 时：`rdx=0x240`（576 B），从 `task+0xd80` 起写 0x240 越过 0xf80 对象，**覆盖相邻 task 的 `task+0x20`（`stack`）**，直接导致 `kthread` NULL。这解释了 7.3.7 的 bug。
  2. 在 `0xffffffff8123c0a5` 处有两条 `.altinstructions`（`cpuid=0x75` 即 `X86_FEATURE_ALWAYS`，replacement 为 `jmp 0xffffffff8123c11a`；`cpuid=0x9a` 即 154 = `X86_FEATURE_XSAVE`，replacement 长度 0 → NOP）。`jmp 0x8123c11a` 会从全局 `0xffffffff823044a4`（`xstate_size`）读尺寸；NOP 路径落入 `mov edx,0x240`。
     - TCG 即使 CPUID 已清 XSAVE、无 leaf 0xD，仍然走到 NOP 路径（`0x8123c0a5` 处字节为 `0f 1f 44 00 00`），说明内核的 `boot_cpu_data` 仍置了 XSAVE 位，或 patch 逻辑另有条件（检查 `apply_alternatives` 的 `boot_cpu_has` 与 `/proc/cpuinfo`/`boot_cpu_data` 看 XSAVE 来源）。
     - 也有一次 `paranoid_xstate_size_valid` 报 `size 576 != kernel_size 832` 后 `x86/fpu: XSAVE disabled`（见 `ff298ee` 实验），说明 CPUID 0xD 的 EBX/ECX 与内核预期 size 832 不匹配（7.3.7 内核 `kernel_size=832`）。若走“宣告 XSAVE”路线，需要让 0xD 的总 size = 0x340？不，832=0x340？实测 `576 != 832`，832 可能是含 xsave header/对齐后的 `xstate_size`+`fpu_kernel_xstate_size`；建议对照 QEMU `-cpu Skylake-Client`（它跑通）的 CPUID 0xD（在 QEMU 中 `0xd/0` EBX/ECX 值与内核日志 `CPUID[0d,*]` 对比）。
  3. 其他线索：TCG `boot_cpu_data` 的 word 4（ECX）与 qemu64 不同（QEMU 0x80002001：仅 SSE3(0)/CX16(13)/HYPERVISOR(31)；TCG 0x80982203 多了 PCLMUL(1)/SSSE3(9)/SSE4.1(19)/SSE4.2(20)/POPCNT(23)）。`0x8123c070` 是 `arch_dup_task_struct`；内核 CPUID(uint32_t*`0xffffffff825189c0` 显式自身覆盖自身，说明内核转换成了明确值，不是未初始化垃圾。
  4. `kthread` 崩溃时 `current->stack=0`，但 `dup_task_struct`（`0xffffffff812718e1` / `812718e6` `mov [r12+0x20], r13`）确实写过 `task+0x20 = 0xffffc900...`；随后被 `0xffffffff81e978da`（memset/memcpy 字节流，源为 `0xffffffff8123c070` 调用的 `memset(rdi,0,rdx)`）清零。dump 时 `task+0xd10` 指向的 `task+0xd80`（FPU 区）与下一个 task 紧邻。
- 诊断工具（可重新加上）：`EHYP_X86_TCG_TRACE=1` 输出 UD/ring/采样；代码里 `write_linear` 可加对 `task+0x20`、`0xffffffff8123c0a5` 的写监控；`EHYP_CPUID_DUMP=1` 打印最终 CPUID 表；`EHYP_CPUID_OVERRIDE=<file>` 可回放别的 CPUID 表。**注意：不要再用会把 `task+0x20` 当写入目标的调试打印导致误判；之前曾因为把 `write_linear` 里的诊断块未提交就 checkout 丢失，改代码务必先 `git add/commit` 或记录 diff。**
- 单元测试：`cargo test -p easy-hypervisor-vmm --locked --lib tcg::tests` → 9 passed；整体回归（见 §5）。

### 4.3 P3 Windows on Arm 11 LTSC
- 设备/固件前置（xHCI、virtio-gpu/input/net、SMBIOS、GICv3+ITS、ACPI/UEFI）已就绪，但**没有任何 Windows 11 Arm64 ISO/VHDX 或 virtio-win ISO 资产**，无法开始安装/启动实测。**需要用户提供资产或授权下载**后继续；不要自作主张下载大型镜像。

## 5. 验证命令与基线

- 工作区测试：`cargo test --workspace --locked --all-targets`
  - 最近一次（`0936a7f` 提交前，含 P4 改动）：lib `500 passed; 2 ignored`，另有 `28/19/11/1/34` 全过（`cargo test --workspace` 各 crate/bin）。P4 `tcg::tests` 9 passed 包含在内。
  - 当前 `0936a7f` 之后未再跑全量，但只改了 `tcg/{cpu,machine}.rs` 且 `cargo build --release` 无 error。
- release 构建 warning 基线：`cargo build --release -p easy-hypervisor-cli --locked` → `6` 个 pre-existing warning（不得新增）。
- aarch64 交叉 check（vmm 全特性，最近通过）：
  ```
  cargo check --target aarch64-unknown-linux-gnu -p easy-hypervisor-vmm --no-default-features \
    --features "kvm,dev-virtio-blk,dev-virtio-blk-legacy,dev-virtio-net,dev-virtio-gpu,dev-virtio-input,dev-virtio-balloon,dev-virtio-rng,dev-virtio-serial,dev-virtio-vsock,dev-virtio-9p,dev-virtio-scsi,dev-virtio-fs,dev-virtio-iommu,dev-virtio-pmem,dev-virtio-mem,dev-virtio-snd,dev-vga,dev-ahci,dev-nvme,dev-tpm,dev-xhci,dev-pflash,dev-applesmc,boot-pvh,boot-bzimage,boot-multiboot,disk-qcow2-zstd,agent-protocol,debug-gdbstub"
  ```
- x86 TCG 本地复现：
  ```
  # 资产（ci/hvf-guest 分支）：microvm-bzImage (7.3.7)、initrd.cpio.gz、disk.img
  # 例：/tmp/hvfguest/microvm-bzImage /tmp/hvfguest/initrd.cpio.gz
  cat > /tmp/x86tcg/m7.toml <<'EOF'
  machine = "microvm"
  hypervisor = "tcg"
  memory_mib = 256
  vcpus = 1
  mptable = true
  pit = true
  irqchip = "split"
  work_dir = "/tmp/x86tcg/work"
  serial_log = "/tmp/x86tcg/serial7.log"
  kernel = "/tmp/hvfguest/microvm-bzImage"
  initrd = "/tmp/hvfguest/initrd.cpio.gz"
  cmdline = "console=ttyS0 earlyprintk=serial,0x3f8 acpi=off nokaslr"
  EOF
  ./target/release/ehyp run --config /tmp/x86tcg/m7.toml
  ```
  - 运行约 7-8s 内核时间（真实耗时约 40-90s，纯解释器慢）。
  - 观察 `/tmp/x86tcg/serial7.log`。
- CI：`.github/workflows/hv-hvf-boot.yml`（prep ubuntu-latest → `ci/hvf-guest` 分支 → macOS intel job：build、codesign、下载 guest 资产、4 个 smoke 步骤 base/SMP/disk/snap）。

## 6. 已知坑与注意事项

1. **`/tmp` 会不定期被清理**（之前 `/tmp/askpass.sh`、`/tmp/test-bzImage`、`/tmp/hvfguest`、`/tmp/x86tcg` 都被清过）。重要资产放 `/root/bt/bzImage` 等持久目录；`askpass.sh` 需可用 `gh auth token` 重建。
2. **不要用 `sleep > 60`**；CI 等待用循环轮询。`timeout` 是本地 shell 用，macOS runner 无 GNU `timeout`；macOS 无 `base64 -w0`。
3. **禁止修改系统级配置**；推送使用代理 `http://mihomo.infra.svc.cluster.local:7890`，`GIT_ASKPASS=/tmp/askpass.sh`，`git -c credential.helper= push origin feat/aarch64`。
4. `cargo check` / `cargo build` 用 `export PATH=/root/.cargo/bin:$PATH`。
5. 解释器当前所有诊断代码（`EHYP_X86_TCG_TRACE`、`ring_push/ring_dump`、`ehyp` trace）均保留在 `exec.rs`，不影响 release warning（6 个）。**任何临时探针打印要记得在提交前删掉/保留在 trace flag 下**；改代码前先 `git diff` 保存避免覆盖丢失。
6. QEMU 对照内核时需要 `-append "console=ttyS0 quiet acpi=off nokaslr"` 并加 `-cpu qemu64`（或 `-cpu Skylake-Client`）与主机不同的 `.text` 打补丁行为；QEMU 跑 7.3.7 内核带 `-initrd` 可到 init（用同一 `initrd.cpio.gz`）。
7. P4 的 x86 解释器“慢”：百万级指令/秒；7.3.7 内核约 5 亿+ 指令到 init，若做长跑需给它 1-3 分钟真实时间。不可用 `timeout` 太短误判为卡死；用 `EHYP_X86_TCG_TRACE=1` 的 `sample n=` 看 RIP 是否前进。
8. `cargo test --workspace` 的 34 项是一组 integration/e2e 测试，需完整环境（本机通过）；aarch64 目标测试另需 `qemu-aarch64`。

## 7. 下一步建议（按优先级）

1. **HVF CI 打通**：先看 `030fc51` 之后 run（最新 `52428418594`），确认 codeload fetch 越过；如果仍失联，查看 runner 是否在 fetch 或 smoke 中崩溃（可能是 HVF vCPU 线程卡住/runner 资源），考虑 `EHYP_HVF_TRACE=1` 输出前几步的 exit reason，或把 smoke 步骤拆小/加 `set -x`。本地无 macOS，只能推送 CI 迭代，每次最多间隔 5-10 分钟轮询。
2. **P4 x86 TCG 解决 kthread 复发 / 进 initramfs**：
   - 当前 `0936a7f`：无 0xD、无 XSAVE/OSXSAVE/AVX、XCR0=0，但实测又卡 `kthread` NULL。先确认这是确定性复现还是取决于内存布局（多次运行看是否总在 `smpboot: SMP disabled` 后崩溃）；用 gdbstub 在 `0xffffffff8123c13f` 打印 `rbx/rdi/rdx`（当前 qemu64 是 `rdx=0x200`；若 TCG 的 `rdx` 仍 0x240，则看 `0x8123c0a5` 是否依然被 NOP，及 `boot_cpu_data` 的 XSAVE 位来源）。
   - 试“宣告完整 XSAVE 且让 0xD EBX/ECX=内核期望 0x340？832？”，查阅 Linux `arch/x86/kernel/fpu/xstate.c` 的 `init_xstate_size` / `paranoid_xstate_size_valid`，让 `CPUID[0d,*]` 与内核 `xstate_size` 一致。QEMU `-cpu Skylake-Client` 可直接对照它跑通时的 CPUID 0xD 输出（内核日志会打印 `CPUID[0d,0..]`）。
   - 若走“无 XSAVE 的 FXSAVE”路线，需找出为何 `0x8123c0a5` 仍被打 NOP（`boot_cpu_has(XSAVE)` 为真的证据）。可在 TCG 里监控 `0xffffffff823044a4` 写入和 `boot_cpu_data` 的 CPUID 来源；注意 `machine/run.rs` 会给 BSP 发 `set_xcr0(0x7)`（需要 TCG 的 `set_xcr0` 忽略/夹取为 0，已做）。
3. **P4 后续**：越过 kthread 后，内核下一处已见 `pick_task_rt+0x69` WARN（空 RT 队列的 `tzcnt 0` 触发 `ud2`，是 `sched_set_fifo` 与空 RT runqueue 的竞态？解释器下多任务调度/`hlt`/中断投递可能不精确，需看 `pick_task_rt` 是否真的空 RT 队列）和 `__alloc_skb`（PREFETCH 已补）等；再往后需要 PIT/LAPIC 定时器中断正常、`init/main.c` 的 `kernel_init` 跑到 initramfs `/init`（busybox）输出 `EHYP_SMOKE_OK` 类标记（参考 `ci/hvf-guest` 的 initrd）。
4. **P3 WoA**：等用户提供 Windows 11 Arm64 ISO/VHDX + virtio-win ISO；之后用 xHCI USB 启动 + virtio-gpu/input/net + SMBIOS 做安装/桌面。
5. 每次改动后按 §5 全量回归，并更新 `docs/remaining-work.md`（记录命令输出/测试结果作为证据）。

## 8. 关键文件索引

- `docs/remaining-work.md`：Round 37 路线图与逐阶段详细记录（P2/P4/P5/HVF-x86 设计、已测结果、已知问题）。
- `docs/ghactrl-guide.md`：**用 ghactrl 启动一个 GitHub Actions runner console 并实时连进去执行命令的指南**（relay.fenjin.org + ghactrl-cli v0.6.0 + `dev-console.yml`；含 dispatch / operator --exec / run+task / 常见问题）。
- `crates/easy-hypervisor-vmm/src/arch/x86_64/tcg/{mod,cpu,exec,machine}.rs`：P4 解释器。
- `crates/easy-hypervisor-vmm/src/arch/aarch64/tcg/{trans,jit,jit_arm64,machine,gic,bus,cpu/*}.rs`：P1/P5。
- `crates/easy-hypervisor-vmm/src/hv_hvf.rs`：HVF-x86 后端；`lib.rs::open_hypervisor`：后端分发。
- `.github/workflows/hv-hvf-boot.yml`、`scripts/hvf-smoke.sh`、`scripts/hvf-snapshot.sh`：HVF CI。
- `crates/easy-hypervisor-vmm/src/arch/x86_64/machine/run.rs`：BSP 设置（CPUID/XCR0/MSR/APICBASE）；`arch/x86_64/platform/cpumodel.rs`：KVM 路径的 CPUID 模型（TCG 的 `default_host_cpuid` 在 `tcg/machine.rs`）。
- 本地资产（可能被清理）：`/root/bt/bzImage`（7.3.9 内核）、`/tmp/hvfguest/`（7.3.7 `microvm-bzImage`、`initrd.cpio.gz`、`disk.img`，`ci/hvf-guest` 分支 tarball 解压）、`/tmp/x86tcg/`（本地测试配置 `m7.toml` 与 `vmlinux737.bin` 反汇编对象）。

---

## 附：2026-12-29 后续进展（P4 x86 TCG + HVF CI）

> 本节为接手记录，接在 0936a7f 之后。

### P4 x86_64 guest TCG：已到用户态 musl init

推送到 `feat/aarch64` 的提交（`c770046` → `7449d85`）依次修了：

1. `c770046` **LAPIC MMIO 接线**：TCG 的 `read_linear/write_linear` 现在直接把 xAPIC 页
   （`APICBASE & !0xFFF`，且 APICBASE.EN 置位）接到 `cpu.lapic`，部分宽度写合并；`signal_msi`/`deliver_ipi`
   改操作每个 vCPU 自己的 `cpu.lapic`（不再写没人读的 `shared.lapics` 镜像）。
   之前 LVT timer/EOI/TPR 写全丢，内核 `smpboot: SMP disabled` 后就没有定时器中断。
2. `c770046` **leaf 0xD 自洽（仅 x87|SSE）**：`TcgX86Vcpu::set_cpuid` 把共用的 `cpumodel` 生成的
   XCR0=7/0x340（含 AVX）改写成 `0xD/0: EAX=3, EBX=ECX=0x240`、无 YMM 子叶。否则内核报
   `XSAVE consistency problem: size 576 != kernel_size 832` → `XSAVE disabled` → 退回 0x240 的
   `memset` 越界写坏相邻 `task_struct.stack`（kthread NULL 解引用）。
3. `e972b91` **BT/BTS/BTR/BTC 内存操作数按位串寻址**：bit ≥ 操作数宽度时有效地址前进
   `(bit >> (3|4|5|6)) * size` 字节（算术右移），位在元素内取 `bit & (bits-1)`。
   之前按位宽取模写回原地址，Linux 100 位 RT 调度位图 prio≥64 的位被写回 word0，导致
   `pick_task_rt` 的 `WARN_ON_ONCE(list_empty(queue))`。
4. `7adec27` **PIO/MMIO pending latch 一次性消费**：`Bus::pio_out/pio_in/read_phys/write_phys`
   命中 latch 后要清掉，否则同一 1024 步预算内后续对同端口/地址的访问被静默丢弃（串口输出
   从 boot console 切到 ttyS0 console 后开始乱码/丢字节）。
5. `7449d85` **进入用户态**：
   - `pf()` 的 #PF 错误码 U/S 位按 CPL（`cs_sel & 3 == 3`）设置（用户态缺页被报成 supervisor
     fault → 内核 oops 杀 init）；
   - `read_descriptor()` 64 位系统描述符（TSS/LDT）16 字节，从 bytes 8..15 取 base[63:32]；
   - `deliver()` 在 CPL3→0 门转移时切到 TSS.RSP0（64 位 TSS 偏移 +4 的低/高 dword，按线性地址
     经当前 CR3 读，位于 cpu_entry_area）再压 5 字帧；
   - `do_syscall()` CS attr 加 L 位（`0x2a9b`）；`do_sysret()` 按架构公式
     `CS=(STAR[63:48]+16)|3, SS=(STAR[63:48]+8)|3`（之前用 `STAR[63:48]|3` 回到 0x23 32 位兼容段，
     REX 前缀不被识别 → musl 第一条 `48 ...` 就 #UD），用户 CS `0x2afb`；
   - 补 SSE2 整数指令：PUNPCKL/H BW/WD/DQ/QDQ（66 0F 60..6D）、PSHUFD（70）、
     PSRLW/PSRAW/PSLLW/PSRLD/PSRAD/PSLLD/PSRLQ/PSRLDQ/PSLLQ/PSLLDQ（71/72/73）、
     PCMPEQB/W/D（74/75/76）、PAND/PANDN/POR（DB/DF/EB）、MOVQ（F3 0F 7E、66 0F D6）；
   - `read_xmm/write_xmm` 先 `fix_va`（MOVUPS 的 RIP 相对地址之前写到 0 → segfault）。

实测：`machine=microvm, hypervisor=tcg` + 7.3.7 bzImage 约 200s 内核时间到 `Run /init as init process`；
musl ld.so 能加载 busybox 并执行到相当深处（`EHYP_SMOKE_OK` 尚未出现：还有 SSE/其它指令缺口，
可用 `EHYP_X86_TCG_TRACE=1` 看 `UD op=/UD 0F op2=`）。

### HVF CI（`hv-hvf-boot.yml`）

- `6e468ae`：guest 资产改由 prep job 写 `actions/cache`（key `hvf-guest-<run_id>-<run_attempt>`），
  macOS boot job 用同 key 恢复（之前 codeload/git 拉 `ci/hvf-guest` 每次卡 40+ 分钟然后 runner lost
  communication）。`ci/hvf-guest` 分支推送保留作归档。
- run 52477655929 已验证 cache 恢复 + verify 通过（秒级），首次进入
  `boot microvm guest under HVF (base - serial + userspace)`；但该 step 在 08:10 开始后 37 分钟仍
  in_progress（step 自身 `timeout-minutes: 5` 没有生效），推测 ehyp 进程在 HVF 调用里不可杀
  （SIGKILL 不生效），其继承的 step stdout 管道一直不关，GitHub Actions 等管道 EOF → 挂到 job 超时。
  下一步：`scripts/hvf-smoke.sh` 里把 ehyp 的 stdout/stderr 重定向到文件（不要继承 step 管道），
  这样即使进程不可杀脚本也能退出并上传日志；再看 base smoke 的 `run.out/run.err/serial.log` 定位卡点。

### 2026-12-29 10:15 追加：SSE 指令补齐（17e8d00 / e577164）

- `17e8d00`：MOVLPS/MOVHPS/MOVLPD/MOVHPD/MOVHLPS/MOVLHPS（0F 12/13/16/17）、
  SHUFPS/SHUFPD（0F C6）、UNPCKL/HPS/PD（0F 14/15）。
- `e577164`：SSE 标量/向量浮点：ADD/SUB/MUL/DIV/MIN/MAX/SQRT（58/5C/59/5E/5D/5F，F3=SS、F2=SD、
  无前缀=PS、66=PD）、CVTSI2SS/SD（2A）、CVTTSS2SI/SD（2C）、CVTSS2SI/SD（2D）、
  COMISS/UCOMISS/COMISD/UCOMISD（2E/2F）、CVTSS2SD/SD2SS（5A）、AND/ANDN/ORPS/PD（54/55/56）。
- 注意：musl ld.so 启动时会执行一条 `xsave64`（0F AE /4 且 REX.W，`48 0f ae 67 40`）——
  这是 Linux 内核信号/上下文路径里的正常片段（不是 UD）。`vec=6`（#UD）在 trace 里大量出现是
  `int3` 信号的正常路径，不是错误；要判断卡点看 serial.log 是否前进。
- 当前状态：加了浮点 SSE 后本地 run43 在 15 分钟内没有推进到 `Run /init`（之前 run41 已到
  `Run /init`），怀疑某个浮点指令实现有误导致 guest 死循环/错算（run41 到 `/init` 是在 17e8d00
  之后、e577164 之前）。接手时先 `git checkout 17e8d00` 对照 `e577164` 的浮点语义（尤其是
  `0x2a` CVTSI2SS/SD 的 64 位符号扩展和 `0x2c/2d` 的截断/舍入）。
- CI：run 52494096238（e577164）在 macOS job 的 `restore guest assets (from prep job cache)` 步骤
  也出现长时间 in_progress（actions/cache 恢复在 macOS runner 上同样不稳定）；上一 run
  52477655929 该步曾 1 秒完成并进入 base smoke，但 base smoke 37 分钟未结束被手动取消。

### 2026-12-29 11:35 追加：XSAVEC、PIC 模式 LAPIC 交付、HVF 回退与 CI fallback

- `5ee539a`：`0F C7 /4`(XSAVEC)/`/5`(XRSTORS)/`/6`(XSAVES, REX.W) 按 XSAVE/XRSTOR 实现。Linux 的
  alternatives 因 leaf 0xD/1 宣告 XSAVEC 会把 `xsave64` 换成 `xsavec64`（`0xffffffff8123bcab`），
  之前被当成 #UD。另加 `EHYP_X86_TCG_TRACE` 的 halted 诊断打印。
- `eed6680`：`acpi=off` 时内核跑 8259 PIC 模式（"No local APIC present"），PIC 中断经
  `Devices::advance_pit -> signal_msi` 写进 LAPIC IRR，但内核不开 LAPIC SVR、不写 LAPIC EOI：
  先因 SVR=0xff 永远 pending=None，开了 SVR 后又因 accept_interrupt 把向量锁进 ISR 永不清零。
  新增 `Lapic::pic_mode`：首次 signal_msi 时 `enable_pic_mode()`（SVR|=0x100），pic_mode 下
  accept_interrupt 只清 IRR 不置 ISR。
- `4bff98a`：HVF `hv_vcpu_run_until(finite deadline)` 失败时不再回退 `HV_DEADLINE_FOREVER`
  （无界 run 会让 vCPU 线程卡在内核里 SIGKILL 不生效，CI step 永不退出），改为返回 Yield。
- `a65c9e5`：HVF CI 的 `restore guest assets (from prep job cache)` 保留 cache 快路径，cache
  miss 时走 4 分钟限时的 codeload fallback（run 52494096238 的 cache 恢复卡了 20+ 分钟）。
- 当前 TCG 状态（run_d，带 trace，600s）：修完 XSAVEC 与 pic_mode 后用户态 init 已执行很久
  （trace 里大量 0x7f../0x55.. 的 vec=14 用户态缺页），最后停在 `default_idle` 的 HLT
  （`0xffffffff81e96aeb`），此时 isr/irr 全 0、没有中断注入；serial.log 停在 `PCI: Fatal`
  之后没有 `Run /init`（ttyS0 的 IRQ4 没交付/或输出没 flush）。下一步：查为什么 PIC 模式下
  定时器/串口中断没再进 LAPIC（`advance_pit` 的 `pending_vector()` 在 strict PIC 下是否
  真能出向量；PIT channel0 是否被重新编程）。

### 2026-12-29 12:55 里程碑：TCG x86_64 guest 跑通 initramfs `/init`，输出 `EHYP_SMOKE_OK`

新增提交（在 `db913b2` 之后）：

- `db913b2`：PIC 模型支持 **OCW2 specific EOI**（`0x60|irq`、`0x80|irq`）与 rotate 形式。Linux 的
  `mask_and_ack_8259A` 会写 `0x60|irq`；只识别 `0x20` 时 PIC 的 ISR 永不清零，IRQ0 只投递一次，
  guest 在 `default_idle` 的 HLT 后再也不醒（`advance_pit` 显示 `isr=0x1` 不变）。
- `764f7da`：**split-irqchip 下 ISA IRQ（gsi<16，非 2）同时驱动用户态 8259 PIC**
  （`inject_irq` 开头 `pit_pic.set_line(gsi, level)` + kick）。之前 `inject_irq` 先查用户态 IOAPIC0
  的 MSI 路由，PIC 模式（`acpi=off`、"No local APIC present"）的 guest 从不编程 IOAPIC RTE →
  `msi_for_gsi` 返回 None → 直接 return，串口 IRQ4（和 i8042 IRQ1）永远到不了 PIC，用户态 tty 写
  等 THRE 卡住，`/init` 的 `echo EHYP_SMOKE_OK > /dev/console` 永远不出现。
- 还加了 `EHYP_X86_TCG_TRACE` 下的 `advance_pit` 状态、`inject_irq PIC`、UART 寄存器写诊断。

实测（`machine=microvm, hypervisor=tcg, acpi=off nokaslr`，7.3.7 `microvm-bzImage` + `initrd.cpio.gz`）：
约 76s 内核时间 `Run /init as init process`，随后 serial.log 出现 `EHYP_SMOKE_OK`，约 245s 内核时间
`reboot: Power off not available: System halted instead`（真实耗时约 4-5 分钟，纯解释器）。

仍未验证：`initrd-smp.cpio.gz`（2 vCPU，TCG 下 LAPIC/IPI 需要 INIT/SIPI 路径）和
`initrd-disk.cpio.gz`（virtio-blk MMIO）。

### 2026-12-29 13:30 追加：F3 0F 7E 修复与 SMP/disk initrd 现状

- `e16ba41`：`F3 0F 7E xmm, xmm/m64`（MOVQ load）只在寄存器源时走了 load 分支，**内存源**时落进
  store 分支（`read_xmm`/`write_operand`）把源地址当目的写，导致 busybox 在 ld-musl 内
  segfault（SMP initrd 运行时首次暴露，RIP `0x7f...` `<f3 0f 7e 05 ...>`）。已修：F3 前缀时
  内存/寄存器源都按 load 处理。
- **SMP initrd（2 vCPU）**：
  - 配置带 `acpi=off` 时内核直接退回 PIC/单 CPU（"No local APIC present"，`smpboot: SMP disabled`）。
  - 去掉 `acpi=off` 后内核能走 ACPI MADT（"Using ACPI (MADT) for SMP configuration information"、
    "Num. cores per package: 2"、"Allowing 2 present CPUs"），但 BSP 在 APIC setup 早期极慢
    （trace 采样在 `0xffffffff8131abd1` 附近，240s 才 ~1.6B 条指令，2 个 vCPU 线程瓜分单线程
    解释器配额），未在 240s 内进入 SMP bringup，**尚未验证** `EHYP_SMP_OK 2`。
- **disk initrd（virtio-blk）**：
  - 能到 `Run /init as init process` 并执行 `poweroff -f`（"System halted instead"）。
  - 但 `/init` 的 `/dev/vda` 轮询循环里（约 231s 内核时刻）`init[1]` 在 ld-musl 内 segfault
    （RIP `0x7f...4146986` ← musl mallocng `free` 的 chunk 头检查，`rax=0` / fault at 0x10），
    此前 serial 只写出 `EHY`（`echo EHYP_BLK_DEV=...` 的前 3 字节）——看起来是堆内存被破坏，
    属于 TCG 解释器仍存在的用户态指令语义 bug，和 virtio-blk 设备本身未验证。
  - 未确认 `disk = "..."` 配置在 TCG 下是否创建了 virtio-blk 设备（`run_disk.out` 只看到
    `blk ioeventfd(datamatch=0) register failed`，这是正常的 KVM-only ioeventfd 告警）。
- next：用更小的 heap 压力测试用户程序定位哪条指令导致 musl malloc 元数据破坏
  （可疑：`bt r/m` 内存/寄存器、`cmov`、`imul`、`cdqe`、`movsxd`、移位），以及 SMP 的
  APIC 路径优化（BSP/AP 线程调度与 `wait_for_sipi` 轮询的 sleep 时间）。

### 2026-12-29 14:55 追加：SSE 移动修复（f766a75）；长 echo 截断根因；virtio-mmio 仍未工作

- `b0ceea0`：`rep_io` 在任意 `Err`（含 #PF）时也把剩余计数写回 RCX，修掉 REP 跨页缺页后重复写。
- `f766a75`：`exec_sse_move` 宽度错误：
  - F3/F2 `0F 11`（MOVSS/MOVSD store）写了 16 字节（应为 4/8 字节），破坏紧随其后的栈/缓冲区；
  - F3 `0F 6F/7F`（MOVDQU）被当成标量 MOVSS，只合并低 32 位 → musl memcpy/memset 结果错乱；
  - reg-reg MOVSS/MOVSD 现在合并低 lane 保留高位。
  验证：`len16`/`v5`/`dbg3` initrd 的长 `echo > /dev/console` 完整输出（之前总在 3 字节后出现 2 字节垃圾+CRLF）。
- **disk initrd 现状**：`/init` 完整运行并输出 `EHYP_BLK_FAIL no /dev/vda dev=`，kernel 没有枚举到
  virtio-mmio 设备。原因：`m_disk.toml` 未设 `[acpi] tables = false`，create.rs 的
  `acpi_off` 为 false，不自动追加 `virtio_mmio.device=` 提示；显式加 `[acpi] tables = false` 后
  cmdline 出现 `virtio_mmio.device=512@0xfeb00000:5`，但依然没有 `/dev/vda`——说明 TCG 的
  Bus/`Exit::MmioRead/Write` 对 virtio-mmio 区域的读写没有正确落到设备上（AHCI 等的 MMIO 也需
  同样检查）。下一步：在 `run_disk_a.out` 中看是否有 `unmodeled` MMIO 端口 / 或 `machine_run` 对
  MMIO 的 dispatch 在 TCG 下是否被调用（`Bus::read_phys` 对 RAM 外地址 -> `IoReq::MmioRead` ->
  `Exit::Io` -> `machine_run` 用 `gpa_to_hva` 还是 MMIO 回调？）。
- SMP initrd（APIC 模式，去掉 acpi=off）：内核识别 2 CPU，但 BSP 在 APIC setup 早期极慢
  （trace 采样在 `0xffffffff8131abd1` 附近），仍未验证 `EHYP_SMP_OK 2`。

### 2026-12-29 18:35 追加：virtio-mmio 结论与 HVF CI 现状

- **disk initrd / virtio-mmio 不是 ehyp 的 bug**：从 bzImage 解出的 vmlinux 里没有
  `virtio_mmio.device=` 的 cmdline 参数解析字符串（`virtio_mmio_init`/`vdev_cmdline` 都不存在），
  即该内核镜像的 `CONFIG_VIRTIO_MMIO` 未编入（或只支持 virtio-pci）；QEMU microvm 下同样
  `EHYP_BLK_FAIL no /dev/vda`。`/sys/bus/platform/devices` 只有 pcspkr/rtc_cmos/serial8250，
  没有 virtio-mmio。所以 TCG 上 disk initrd 的 `EHYP_BLK_OK` 不可达（除非换带 virtio-mmio 的内核
  或在 ACPI 里描述设备）。
- **HVF CI（hv-hvf-boot.yml）70 个 run 0 成功**：所有能走到 base smoke 的 run 都卡死到
  runner lost communication（50+ 分钟）。早期（12-28）的失败是可读的：`hv_vm_create=0xfae94007`
  （HV_DENIED，缺 hypervisor entitlement），之后 codesign 修好后变成卡死。本地无 macOS，无法直接
  复现；下一步可在 hv_hvf.rs 把 `hv_vcpu_run_until` 换成 `hv_vcpu_run`（不带 deadline，简单路径）
  或把 step 循环加步数上限 + 定期打印，推一次 CI 看日志。

### 2026-12-29 23:59 追加：SMP AP 打通 + 0x66 Jcc rel32 修复

- `13743dd`：**TCG SMP 的 AP 能启动了**（内核日志 `smp: Brought up 1 node, 2 CPUs` /
  `smpboot: Total of 2 processors activated`）。修复点：
  - `fetch8`：非长模式取指线性地址 = `CS.base + RIP`（SIPI 后 CS.base = eip<<12、RIP=0）；
    实模式 `load_seg`/`seg_base` 用 selector<<4，不再查 GDT。
  - 新增 `0xEA/0x9A` far JMP/CALL（trampoline 用 `ljmp $__KERNEL32_CS,$startup_32` 进保护模式）。
  - ModRM 16 位寻址（`fetch_ea_rm_index` 与 `0F 01` 的 `modrm_rest`）：rm=6 disp16 直接地址，
    BX/BP/SI/DI 基址+变址，不读 SIB（trampoline 的 `lock bts [tr_lock]`、`lgdtl tr_gdt`）。
  - `0F 8x` Jcc 在 16 位代码（无 0x66）是 rel16；之前恒读 rel32 吃掉了下一条 `66 b8 imm32`。
  - PUSH/POP/PUSHF/POPF 宽度按 0x66 覆盖（16 位代码里 0x66 选 32 位栈操作）；长模式 PUSH/POP
    r64 恒 64 位（不需要 REX.W；0x66 变 16 位）；`jmp_rel` 在 16 位模式双加位移的 bug。
  - TCG `shared.cpuid`：AP 继承 BSP 的 CPUID 表（AP trampoline 的 verify_cpu 在
    `setup_x86_ap` 设 CPUID 之前就跑，之前读到空表 → no_longmode）。
- `c866730`：**0x66 前缀的 Jcc/CALL/JMP 在非 16 位代码里仍是 rel32**（GCC 用 66 前缀 Jcc 做填充，
  按 rel16 解码会错位，用户态跳到未映射地址）。这修掉了 `busybox grep`（musl `regcomp`）在 TCG
  下必现的 segfault（`ld-musl` 0x30c92 / 0x1e15b 的 `movslq (%base,%idx,4)`）。
  注：该 segfault 与 SMP 无关（1 vCPU、acpi=off 同样复现），只是之前 initrd 没调用 regex。
- 仍未解决：`busybox grep` 在 ACPI 模式下仍会 segfault（acpi=off 通了）；同一 initrd 在 QEMU 正常。
  `USER #PF` trace 显示还有 `rip == cr2` 的取指缺页（跳到未映射地址），怀疑另一条指令语义不对
  （待查：可能是 `bt/bts`、`shld/shrd`、`idiv` 或 `cmov`）。

### 2026-12-30 01:25 追加：HVF CI 基础设施修复

- 现象：`hv-hvf-boot.yml` 之前卡在 `restore guest assets (actions/cache)` 20–60 分钟，后来卡在
  `verify guest assets` 的 `ls -la guest`，`timeout-minutes` 不生效，只能被下一次 push 的
  `cancel-in-progress` 取消。
- 改动：
  - `c55f952`：verify 改用 python `os.listdir/os.stat`（`ls -la` 在 hosted macOS runner 上挂死）；
  - `006d1e5`：去掉 macOS 上的 `actions/cache` restore，改成有界的 codeload 下载（`max-time 150`，
    2 次重试）——现在 fetch/verify 都是 2 秒内完成；
  - `a9feb69`：base smoke 步骤前加 20s 有界 HVF 预检 probe（`hv_vm_create/hv_vcpu_create/
    hv_vcpu_run_until`），输出在超时时也会打印；
  - `377a62e`：`hvf-smoke.sh` 用 `setsid` 启动 ehyp 并重定向 stdin/stdout/stderr（卡在 HVF 里的
    子进程不会占住步骤输出管道），CI 步骤用 python `subprocess.run(timeout=300)` 硬超时包装并
    dump 日志。
- 仍未解决：带预检 probe 的 run 在 base smoke 步骤仍然卡住（连 20s probe 的 python timeout
  都没返回 → 步骤本身卡在 macOS runner 上，疑似 runner 或 HVF 在这个 runner 上不可用）；
  需要真实 macOS 机器确认。

### 2026-12-30 07:55 追加：HVF 卡死的真正原因（用可控 macOS 26 Intel runner 实测）

- 通过自托管 relay（relay.fenjin.org）+ ghactrl 在 GitHub-hosted `macos-26-intel` runner 上开了一个
  交互式 console（`dev-console.yml`，需要把 ghactrl action release 从 v0.0.8 升到 v0.6.0，因为
  `action@main` 会传 `-max-downtime/-max-runtime`，v0.0.8 agent 不认）。
- 实测环境：`Macmini6,2` / `Intel(R) Core(TM) i7-8700B` / macOS 26.7.3 (25G342) /
  `kern.hv_support=1`、`kern.hv_vmm_present=1`，CPU features 里 `VMM` 置位 → **runner 本身是一台虚拟机
  （L1 里再跑 HVF 是 L2 嵌套虚拟化）**。
- 结果：`hv_vm_create=0`、`hv_vcpu_create=0` 都成功（probe A 2 秒过），但**一旦调用 `hv_vcpu_run` 或
  `hv_vcpu_run_until`（哪怕 vCPU 完全没配置 VMCS、或只是映射一页 `hlt`）**：
  - fork 出来的子进程 10-15s 不返回（watchdog 打印 `CHILD STILL STUCK after 10s`）；
  - 随后同一个 job 的 ghactrl agent 失联（`/agents` 里条目消失或 ping 超时），job 在 GitHub 上永远
    `in_progress`，`timeout-minutes` 也不生效 —— 与 CI 里 `hv-hvf-boot.yml` 所有 base smoke 卡死的现象
    完全一致。
  - 在 hvf-mac9 上把当前 `feat/aarch64` 的 `ehyp` 构建出来（`cargo build --release -p easy-hypervisor-cli
    --locked`，需先下载 protoc 29.3 osx-x86_64），跑 `scripts/hvf-smoke.sh`，同样在 vCPU 执行时 agent 立刻
    失联。
- 结论：**不是 `hv_vcpu_run_until` 的 deadline/preemption-timer 问题，而是这些 hosted macOS runner
  （本身就是 VM、`kern.hv_vmm_present=1`）里 HVF 执行 guest vCPU 会导致 runner VM 死掉/不可响应**。
  所以之前对 `hv_vcpu_run_until` 的二分结论（probe A 过、probe B 挂）只是因为它也是第一个进入 vCPU
  执行的地方；换成阻塞式 `hv_vcpu_run`（`6cf1600`）同样会挂。
- HVF 后端代码/CI 无法在 GitHub-hosted macOS runner 上验证；需要 bare-metal Intel Mac（`kern.hv_vmm_present=0`）
  或换成一个支持 HVF 嵌套的 macOS 环境。`ci.py` / `.github/workflows/hvf-console.yml`（gha-runner
  orchestrate 方案）和 `dev-console.yml` v0.6.0 保留作为在真实 macOS 上验证的入口。

### 2026-12-30 10:45 追加：AAVMF UEFI + TCG aarch64 打通到 Linux initramfs / systemd

- 在 x86_64 与 arm64 Ubuntu 26.04 本机实测（`~/work/armtcg/uefi-linux2.toml`，先 `apt-get download qemu-efi-aarch64`
  取 `AAVMF_CODE.fd`/`AAVMF_VARS.fd`，用 Ubuntu 26.04 arm64 cloud image 的 `root.raw` 作盘）：
  `uefi firmware (2025.11-3ubuntu7.4) → BdsDxe: starting Boot0002 "UEFI Misc Device" → grub → Linux 7.0.0-48 →
  ACPI RSDP EASYAR → GICv3 (redistributor 0x80a0000, LPI property table) → virtio_blk virtio0 [vda] →
  Run /init as init process → systemd[1]: Detected architecture arm64`，一直走到 initrd 的
  `systemd-tmpfiles-setup-dev`（与 DT 直启同点；TCG 下 initrd 解包/启动很慢，约数十秒到分钟级）。
- **关键修复**：ESB 上 `/EFI/UBUNTU/grub.cfg` 原本只有 `configfile ($root)/grub/grub.cfg`，真正的 grub.cfg 在
  ext4 boot 分区的 `/grub/grub.cfg` 只有 `console=ttyAMA0`——ACPI 路径下 ttyAMA0 没被注册，Linux printk
  全丢（serial 停在 415 字节）。把 ESP 的 grub.cfg 换成直接菜单并加 `earlycon=pl011,0x09000000` 后，Linux
  日志完整可见。CI 里用 python 从 `/grub/grub.cfg` 提取 `vmlinuz-*`/`initrd.img-*`/fs-uuid 再生成该文件。
- 实测 trace（`EHYP_NO_PACKED_RING=1` 可避开 AAVMF 的 packed ring 分支；`EHYP_TRACE_VIRTIO_PCI` /
  `EHYP_TRACE_BLK_WORKER` 看 virtio-pci-blk 交互；`EHYP_ARM_PC_SAMPLE=<N>` 打 PC 采样）：AAVMF 的
  VirtioPciDeviceDxe 用 split ring 读盘 3629 个扇区（GPT/EFI 分区/grub/内核 32KB 块）→ 进入 EL1 内核
  地址 0xffff80008xxxxxxx → EL0 用户态。qemu 对照（同 AAVMF + root.raw，`qemu-system-aarch64 -M virt ...
  -drive if=pflash,file=AAVMF_CODE.fd -drive if=pflash,file=qvars.fd -drive file=root.raw,if=virtio`）约 50s
  到 Linux+dracut，确认固件/镜像本身没问题。
- 新增 `.github/workflows/arm64-uefi-tcg.yml`（矩阵 ubuntu-26.04 + ubuntu-26.04-arm）：下载 AAVMF、
  cloud image、从 root.raw 提取 ESP + 打 grub.cfg 补 earlycon、ehyp UEFI 启动、grep serial 里
  `UEFI firmware`/`BdsDxe`/`Linux version`/`Run /init as init process`。run 52733571657 已触发。
- 尚未做：Windows on Arm 安装/启动（需要 arm PCI cdrom/virtio-scsi、xHCI 安装介质、virtio-win arm64 驱动等）。
