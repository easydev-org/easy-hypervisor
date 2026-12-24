# WHPX vs KVM 不对齐清单（记录，暂不实现）

> 状态：**记录 / 暂缓**（用户要求“暂时放下 windows whpx，把与 linux kvm 不对齐的地方记录下来”）。
> 来源：`crates/easy-hypervisor-vmm/src/hv_whpx.rs`、`hv_kvm.rs`、`hv.rs`、`crates/easy-hypervisor-cli/src/*.rs`、
> `docs/architecture.md` §20、`docs/remaining-work.md` 以及本轮在 `windows-latest` runner 上的实测结果。
> 判断标准：**语义等价**（guest 可见行为一致）vs **仅实现路径不同**（可接受的降级）。只列“与 Linux KVM 行为/能力不对齐”的项。

## 1. 硬件/内核旁路优化降级（语义等价、但路径不同，已接受）

| 项 | KVM | WHPX | 状态 |
|---|---|---|---|
| irqfd / ioeventfd | `KVM_IRQFD` / `KVM_IOEVENTFD` 内核旁路，设备完成直接唤醒 vCPU 并注入中断 | 无内核旁路；`register_irqfd`/`register_ioevent` 走 trait 默认（`HvError::Unavailable`），设备完成在 vCPU 退出路径直接服务，wake 走 `WHvCancelRunVirtualProcessor` | 语义降级，已接受 |
| in-kernel irqchip（PIC/IOAPIC/PIT） | `KVM_CREATE_IRQCHIP` + `KVM_CREATE_PIT2`，`set_irq_line`/`get_pit_state`/`set_pit_state` 可用 | 无内核 PIC/IOAPIC/PIT：`requires_userspace_irqchip()` 恒为 true，机器强制 split 路径（用户态 `pit_pic.rs`/ioapic 模型）；`init_irqchip` 为 no-op，`get/set_pit_state` 为默认（`Unavailable`），WHP 只提供 LAPIC | 语义等价（split 路径），但 KVM 专有路径不可用 |
| TSC-deadline timer | `KVM_CAP_TSC_DEADLINE_TIMER`，guest 写 `MSR_IA32_TSC_DEADLINE` 由内核 LAPIC 触发 | 不声明 CPUID.1:ECX bit24（`tsc_deadline_timer()` 返回 false）；写 `WHvX64RegisterTscDeadline` 在运行期返回 `WHV_E_INVALID_REGISTER_VALUE`、reset 期写 0 会让 WinHvPlatform 崩溃；Linux 自动退回标准 LAPIC timer (LVT) | 语义降级（APIC timer），已接受 |
| TSC 频率/时钟 | `KVM_GET/SET_CLOCK` 整块 `kvm_clock_data`（含 clock、flags、realtime），`KVM_GET_TSC_KHZ` | 自实现 kvm-clock：`get/set_clock_state` 仅 8 字节虚拟 TSC（VP0 的 `WHvX64RegisterTsc`），`set_clock_state` 前必须 `WHvSuspendPartitionTime`；`get_tsc_khz`/`set_tsc_khz` 是软件字段（`tsc_khz`，写不改变 WHP 时钟）；`get_supported_cpuid` 之外的 KVM paravirt 叶子（0x40000001）仅声明 kvmclock（bit0/3/24） | 语义等价但颗粒度不同：**不保存/恢复** KVM clock 的 realtime 与 per-vCPU 计数演进基准（快照只恢复 VP0 TSC） |
| kvm-clock MSR | KVM 内核直接维护 `pvclock_vcpu_time_info` 页 | `MSR_KVM_SYSTEM_TIME(_NEW)` / `MSR_KVM_WALL_CLOCK(_NEW)` 软件维护并写 guest RAM；`HypercallExit` 对 KVM `VMCALL` 返回 `-KVM_ENOSYS`（没有 KVM_HC_CLOCK_PAIRING / SEND_IPI 等 hypercall） | 语义等价（Linux kvmclock/ptp_kvm 均可退） |
| MSI 路由 | `KVM_SET_GSI_ROUTING` 内核路由表（base + dynamic） | `set_msi_route`/`remove_msi_route` 只记录到 `routes` Map（诊断用），`set_base_routes` 默认 no-op；`signal_msi` 直接解 MSI addr/data 调 `WHvRequestInterrupt`（**忽略 routes 表**） | 路径不同；设备 MSI-X 向量由各自设备 `take_pending_msi` 直投，不依赖路由表 |
| `set_irq_line` | `KVM_IRQ_LINE` 断言 level line | 返回 `HvError::Unavailable`（无内核 IOAPIC；机器全部走 split + 用户态 IOAPIC/PIC + `signal_msi`） | 调用面不同（windows 分支不会调用到） |
| MP state / INIT-SIPI | `KVM_SET_MP_STATE`（`MP_STATE_UNINITIALIZED/HALTED/RUNNABLE`），`KVM_SET_SREGS` 的 INIT/SIPI 走内核 | 用 `WHV_REGISTER_INTERNAL_ACTIVITY_REGISTER` 位映射（bit0 StartupSuspend=UNINITIALIZED, bit1 HaltSuspend=HALTED, bit2 IdleSuspend），AP 启动由机器 `machine_ap.rs` 走 WHP；**不能像 KVM 那样用 `KVM_SET_MP_STATE` 单独模拟** | 语义映射，但 `get/set_mp_state` 只映射这三个状态；不暴露 `MP_STATE_SIPI_RECEIVED` 等 |
| VAPIC / vapic_addr | `KVM_SET_VAPIC_ADDR` 开启 guest 侧 APIC 加速 | 默认 trait no-op（未实现 `set_vapic_addr`），某 host 上 `set_vapic_addr` 返回 Unavailable（`hv_whpx.rs` 无该方法覆写） | 未实现（加速优化，语义不影响） |
| 调试/GDB | `set_debug`（KVM guest debug 控制寄存器），`debug-gdbstub` | `set_debug`/`debug_arm` 在 WHPX 为 no-op（`debug_armed` 注释）；GDB stub 在 Windows 上不可用（`set_debug` 未覆写） | 功能不对齐 |
| `vcpu_from_raw_fd` | 从 dup 的 vCPU fd 重新构造 `Box<dyn Vcpu>`（用于多线程/句柄迁移） | 未实现（trait 默认 `Unavailable`） | 功能不对齐（WHP 无 fd 模型） |
| `raw_id` | KVM VM 的 raw fd | WHP partition handle（`isize`） | 平台对象不同（仅用于诊断） |

## 2. CPUID / CPU 模型

| 项 | KVM | WHPX | 状态 |
|---|---|---|---|
| CPUID 表来源 | `KVM_GET_SUPPORTED_CPUID` 宿主表，再按闭集 `cpumodel` 过滤；`cpu = "host"` 直接透传 KVM supported CPUID | 临时 WHP partition 里 `WHvGetVirtualProcessorCpuidOutput` 采样宿主叶；闭集模型同样的 `cpumodel` 过滤；**`cpu = "host"` 也走 `build_cpu_model` 前的分支**（`self.cpu_model != Host` 判断在 `machine_run.rs`，WHPX 的 `supported_cpuid` 返回固定表） | 语义基本对齐，但 **Host 透传**在 WHPX 上不是真正的宿主 CPUID（WHP 输出的 CPUID 仍是 WHP 合成的表） |
| `set_cpuid` 生效范围 | `KVM_SET_CPUID2` 让内核对 guest 发起的 CPUID 直接应答（含未知叶） | 只保存到 `self.cpuid`，实际应答全靠 `WHvRunVpExitReasonX64Cpuid` 退出，由 `handle_cpuid` 查表（**每次 CPUID 都是 VM exit**，性能差异） | 语义等价（对已建模叶），性能不同；未建模叶由 CPUID exit 决定 |
| host CPUID 采样时机 | 内核 ioctl 随时可取 | `WhpxHv::supported_cpuid()` 每次新建/销毁一个临时 WHP partition + VP 采样（开销大、每 VM 创建一次） | 路径不同 |
| `msr_index_list` | 有（KVM 可查询 MSR index list） | 默认空（未覆写） | 未实现 |

## 3. 寄存器 / 状态 / 快照

| 项 | KVM | WHPX | 状态 |
|---|---|---|---|
| `IA32_APIC_BASE (0x1b)` | `KVM_GET/SET_MSRS` 直接读写 APIC base MSR | `WHvX64RegisterApicBase` 读/写都会让 WinHvPlatform 崩溃（0xC0000005），改为每 vCPU 软件模拟 `apic_base`（BSP bit 固定），CPUID.1:EDX.APIC、MSR 0x1b、get/set_sregs、get/set_msrs 都从软件值应答 | 语义等价（软件模拟） |
| MTRRdefType (0x2FF) / MTRRcap (0xFE) | KVM 读写真实 MSR | 软件模拟固定值（`(1<<11)|0x6` 和 `0x508`），写忽略；`WHvX64RegisterMtrrDefType` 写也崩 | 语义等价（qemu WHPX 也从不编程 MTRR） |
| TSC (0x10) / TSC_DEADLINE (0x6E0) | 正常读写 | 写被忽略/跳过（WHP 写这些寄存器崩溃）；`set_msrs` 里 `0x10/0x6E0` 直接 continue | **不对齐**：恢复时 `set_msrs` 里的 TSC/TSC_DEADLINE 值不写入（TSC 由 `set_clock_state` 单独恢复 VP0；TSC_DEADLINE 本来就不声明） |
| MSR 全集 | `KVM_GET/SET_MSRS` 可批量任意 MSR（失败返回错误） | 只认 `msr_name()` 映射表里的少数 MSR（EFER/STAR/LSTAR/CSTAR/SFMASK/KERNELGSBASE/PAT/SYSENTER/FS_BASE/GS_BASE 等）；`get_msrs` 对未知 index 跳过、`set_msrs` 静默忽略失败 | **不对齐**：非映射 MSR 在快照恢复/调试读写时被丢弃而不是报错 |
| `set_msrs` 错误处理 | 任一 MSR 写失败即返回错误 | 逐个写并 `let _ =` 忽略失败 | **不对齐**（错误被吞，可能掩盖状态丢失） |
| XSAVE / XCR0 | `KVM_GET/SET_XSAVE`、`KVM_GET/SET_XCRS`；未置 OSXSAVE 也可取 | 仅 CR4.OSXSAVE 置位后可读/写 XSAVE；`get_xcr0`/`set_xcr0` 直接读 `WHvX64RegisterXCr0` | 语义基本对齐（OSXSAVE 前返回 Unavailable） |
| `LAPIC` 状态 | `KVM_GET/SET_LAPIC` = xAPIC 寄存器页（1024 字节，16 字节步长） | `WHvGet/SetVirtualProcessorState(InterruptControllerState2)` 紧凑 `HV_X64_INTERRUPT_CONTROLLER_STATE`（44×u32=176 字节）；需逐字段转换（含 x2APIC 扁平 id ↔ xAPIC id<<24），`set_lapic` 完整回写含 CounterValue | 语义对齐（转换层） |
| `get_irqchip_state` / `set_irqchip_state` | 返回/设置内核 PIC/IOAPIC 原始 `kvm_irqchip` 字节 | 返回空 `Vec`、设置 no-op（PIC/IOAPIC 是用户态模型，由 Devices 快照保存） | 语义等价（状态在另一层），但 trait 调用面不同 |
| `debug_snapshot`（RIP/RSP/CR3/RFLAGS/CR2） | KVM_GET_REGS/SREGS 实时读 | 读实时 WHP 寄存器（`WHvX64RegisterRip` 等），**但 `rflags`/`cr2` 在某版本上语义略不同** | 基本对齐 |

## 4. 机器 / 设备 / 平台能力差异（Windows 上显式拒绝或降级）

| 项 | KVM（Linux） | Windows WHPX | 状态 |
|---|---|---|---|
| virtio-blk io_uring worker / ioeventfd 批量完成 | `virtio_blk_worker.rs`（io_uring + eventfd 异步完成） | `spawn`/`spawn_with_dma` 在 `cfg(not(unix))` 返回 `Unsupported`，退回同步 virtio-blk（在 vCPU 退出路径完成） | 语义等价，性能降级 |
| TAP 网络 | `/dev/net/tun` + `tap.rs` | 配置校验拒绝 `tap+up`；只能 in-process slirp（NAT/DHCP/DNS/TCP/UDP 转发） | 功能不对齐（无二层桥接） |
| vhost-user（blk/net/gpu/scsi/vsock/fs/generic） | Unix socket + memfd/hugetlbfs，外部 qemu 风格后端 | 配置校验显式拒绝（需要 Unix socket + 共享内存 fd） | 功能不对齐（明确不做） |
| virtio-9p / in-process virtio-fs | Unix 元数据 / vhost-user | 配置校验显式拒绝 | 功能不对齐（明确不做） |
| virtio-pmem / virtio-mem | mmap 文件 / 动态 KVM slot plug | 配置校验显式拒绝（`build_pmem_pci`/`build_mem_pci` 在 Windows 没有路径） | 功能不对齐 |
| TPM (swtpm) | Unix socket 连 swtpm | 配置校验拒绝（需要 Unix socket） | 功能不对齐 |
| sandbox（Landlock + seccomp） | `sandbox.rs` strict 模式 | 配置校验拒绝（`sandbox.strict` requires Linux Landlock/seccomp） | 功能不对齐（平台原语） |
| RAM backend memfd / hugetlbfs | memfd_create / MAP_HUGETLB | 配置校验拒绝（仅 anonymous） | 功能不对齐 |
| unix-socket 端点（serial/vsock listen/agent forward/supervise/agent） | Unix socket | 配置校验拒绝 unix: 目标；控制面/监督/agent ingress 改走 `tcp:127.0.0.1:<port>`（由 work_dir 派生稳定端口） | 语义近似（TCP loopback 替代 Unix socket，无文件系统权限隔离） |
| vhost-user 的 `memory backends` 校验顺序 | 先校验 `backend=vhost-user` 需要 memfd/hugetlbfs | Windows 平台校验在通用校验之后，vhost-user 会先命中“需要 memfd/hugetlbfs”再命中“Windows 不支持” | 仅报错文本不同（见 `validate_platform_for`） |
| `set_irq_line`（非 split 路径） | KVM 内核 IOAPIC/PIC 支持 | `Unavailable`（不适用） | 调用面差异 |
| `KVM_HC_*` hypercall（CLOCK_PAIRING / SEND_IPI / PV_UNHALT 等） | 内核实现 | 一律 `-KVM_ENOSYS`，CPUID 0x40000001 只声明 kvmclock 位；Linux 关闭 paravirt 子特性 | 语义降级 |
| `cpu_features.raw_xsave` / host XSAVE | KVM 提供宿主 XSAVE 布局 | WHP 用自己合成的 CPUID 0xD 表（`DefaultResultRbx`），无 host XSAVE 原始布局 | 语义不同 |
| nested virt / SVM/VMX 位 | 受 KVM 控制（闭集模型 mask 掉 SVM bit2；VMX 需核对） | WHP 输出表经同一 `cpumodel` 过滤（`build_cpu_model` 同样处理） | 基本对齐（同走闭集模型；Host 模型例外，见上） |
| `machine_run` 的 `KVM` 专属优化（irqfd/ioeventfd 注册路径、mperf RDMSR 修正） | KVM 存在 | WHPX 的 `register_irqfd`/`register_ioevent` 等走默认 `Unavailable`，设备层在 cfg(windows) 跳过；`mperf_fix` 只在 KVM 有 | 路径不同 |
| 快照：q35 2 vCPU 恢复、q35 整机快照 | KVM 已实测（`docs/remaining-work.md`：q35 2 vCPU 可恢复） | WHPX 只实测了 microvm 1 vCPU 快照/跨进程恢复；q35 整机/多 vCPU 快照未验证 | **验证缺口** |
| 快照：KVM `kvm_clock_data` 的 realtime/多 vCPU TSC 基准 | 保存整块 `kvm_clock_data` | 只保存 VP0 TSC 8 字节；多 vCPU 的 TSC 偏移/时钟基准不保存 | **语义差距（多 vCPU 快照时）** |
| `serve` HTTP 控制面在 WHPX 的功能面（screenshot/key/type/agent 反向通道） | KVM 已覆盖 | 只验证了 `/healthz`、`/api/state`、`POST /api/command` 的 state/restart/stop；**`/api/screen.png`、输入注入、agent 反向通道未在 WHPX 验证** | **验证缺口** |
| `-cpu host` 等价性 | KVM 真透传宿主 CPUID | WHP `host_cpuid_table()` 在临时 partition 上采样，且 `WhpxHv::supported_cpuid` 是固定表；`cpu = "host"` 仍被 `build_cpu_model` 过滤（除 `cpu_model != Host` 分支外） | **语义不对齐（Host 模型）** |
| CPUID 退出性能 | 内核对已建模 CPUID 直接应答（无 exit） | 每次 CPUID 都是 `WHvRunVpExitReasonX64Cpuid` 退出（含 `CpuidExitList` 拦截） | 性能差异（影响 guest CPU 探测循环） |
| MMIO/PIO 指令模拟 | KVM 内核/硬件直接执行大多数指令；仅 MMIO 缺页退出由 VMM 模拟 | WHP 对 MMIO `MemoryAccess` 退出不填 `InstructionLength`，且不执行指令；后端自行解码（MOV/MOVZX/MOVSX/ALU/REP MOVS/REP INS/OUTS 等）并逐次退出（`REP MOVS` 每 8 字节一次 exit，q35 引导性能瓶颈） | 路径不同 + 性能差异；解码器覆盖的指令集有限（未覆盖的会 `InternalError`） |
| `handle_msr` 未知 MSR | 内核返回 `KVM_EXIT_X86_RDMSR/WRMSR` 由 VMM 应答 | 未知读返回 0、未知写忽略（`X64MsrExitBitmap` 仅拦截 UnhandledMsrs/TscMsrWrite/ApicBaseMsrWrite） | 语义近似（qemu WHPX 同） |
| `init_irqchip` 时钟读取 | `vm.get_clock()` 初始化 KVM 时钟 | no-op（WHP 无） | 路径不同 |
| `get_pit_state`/`set_pit_state` | KVM PIT2 状态 | trait 默认 `Unavailable`（用户态 PIT 状态在 Devices 快照里） | 状态存储位置不同 |
| `guest_clock_ns()` | `KVM_GET_CLOCK.clock`（guest NS） | VP0 TSC 换算（`tsc * 1e6 / tsc_khz`）；WHP 时钟可能暂停（`WHvSuspendPartitionTime` 后），可能与 KVM `clock` 单调性略有差别 | 近似等价 |
| `set_vapic_addr`/`set_debug`/`vcpu_from_raw_fd`/`msr_index_list` | 已实现 | trait 默认 no-op / `Unavailable` | 功能不对齐 |
| Windows 平台能力校验的“先校验顺序” | 不适用 | `MachineConfig::validate` 先做通用 `VirtioConfig::validate`（如 `vhost-user` 需要 memfd），再 `validate_platform()`；因此某些配置在 Windows 报的是通用原因而不是“Windows 不支持” | 报错文本/顺序差异 |
| `whpx-boot` 与 `kvm-boot` 覆盖面对齐 | kvm-boot 15 步左右（microvm/split/sandbox/hot-restart/soak） | whpx-boot 21 步（额外有 q35/OVMF/published disks/serve fork/multi 等），但 **没有 sandbox、没有 kvm 式 `--seccomp`、没有 23-OS 全量矩阵** | 覆盖面不同（各有侧重） |

## 5. 优先修复建议（若将来回到 WHPX）

1. **快照状态完整性**：`set_msrs` 静默丢弃未知 MSR（应返回错误或至少记录）；`set_msrs` 的 `TSC`/`TSC_DEADLINE` 跳过导致 **跨进程恢复后 guest 的 TSC 依赖 `set_clock_state` 单独恢复**，多 vCPU 的 TSC 偏移不保存（KVM 保存整块 `kvm_clock_data`）。
2. **`cpu = "host"`**：WHPX 的 supported_cpuid 固定表 + `build_cpu_model` 分支对 Host 的处理应显式说明“WHp 合成表”或在 Windows 上拒绝 `cpu = "host"`（避免用户误以为等价 KVM `-cpu host`）。
3. **q35 整机快照/恢复验证**与 **serve 控制面 `screenshot`/输入/agent 反向通道** 的 WHPX 实测（当前仅有 microvm 1 vCPU 快照验证）。
4. **`set_debug` / GDB stub**：Windows 上不可用，应在配置层显式提示而不是静默 no-op。
5. **解码器覆盖面**：MMIO/PIO 未覆盖指令导致 `InternalError`，可先做“未知指令时给出清晰诊断”而不是直接停机。

> 注：本清单只记录“不对齐/降级/缺口”，**不包含**已明确不做的功能（virtio-gpu 3D、crypto/i2c/gpio/spi/can in-process 核心、e1000/e1000e、vhost-user/virtio-fs 真实后端 e2e），也不包含纯实现细节（如 WHV_REGISTER_VALUE 16 字节对齐、LAPIC 紧凑状态转换、REP MOVS/ALU 模拟等在 `docs/architecture.md` §20 有详细记录的内容）。
