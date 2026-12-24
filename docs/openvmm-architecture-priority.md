# OpenVMM 架构借鉴优先级（easy-hypervisor / ehyp）

> 对照对象：OpenVMM 的官方 Guide —
> [mesh 总览](https://openvmm.dev/guide/reference/architecture/openvmm/mesh.html)、
> [mesh usage](https://openvmm.dev/guide/reference/architecture/openvmm/mesh/usage.html)、
> [mesh internals](https://openvmm.dev/guide/reference/architecture/openvmm/mesh/internals.html)、
> [Worker sandboxing](https://openvmm.dev/guide/reference/architecture/sandbox.html)、
> [OpenHCL processes](https://openvmm.dev/guide/reference/architecture/openhcl/processes.html)。
>
> 约束：ehyp 是 **Linux-only、单机、KVM、静态拓扑** 的 VMM，目标仍是"一个静态二进制 + 桌面交互 + 多 OS 回归"。
> 借鉴的是 **设计形状**，不是移植 OpenVMM 的实现（不引入 `mesh` 多 crate 体系 / ALPC / 动态端口迁移）。

## 现状速览

| OpenVMM 概念 | ehyp 现状 | 差距 |
|---|---|---|
| 统一 typed channel（`Sender/Receiver/Rpc/oneshot/pipe/Cancel`） | **`EHYP-IPC/1` 统一帧**（`cli/src/ipc.rs`）：版本头 + `id` + `op` + 长度前缀 payload；`agent.sock`/`supervise.sock`/`run.sock`/`ingress.sock` 及新增 leader 本地 `control.sock` 全走它；服务端按连接多路复用（乱序完成按 id 关联）、`cancel` 控制帧、每连接 64 in-flight 上限（超限返回 ERR）、阻塞 handler 在 blocking pool；远端 guest 反向 agent 仍是既有 `agent_reverse` 线协议 | 已覆盖本地控制面；HTTP `/api/command` 保留 JSON 兼容层；无跨主机 mesh（不需要） |
| Worker 生命周期（`Parameters/State/run`、热重启、Inspect） | `supervise` 已在 `0b55094` 打通热重启（`restart` = 快照→杀→`--restore`），`inspect` 返回设备/vCPU/后端状态；快照 v3（`02ef7ee`）含多 vCPU + irqchip/PIT + 设备状态，非“仅 BSP” | 仅剩 leader 直接 fork `run` 减一层（可选） |
| 异步设备 I/O（`read_io(..).await`、`Defer/PollToken`、`PollDevice`） | 骨架已有：`vp.rs` 的 `run_vp_async*`、`defer.rs` 的 `IoResult::Defer/PollToken/EventSignal`、`cpuio.rs`；**BSP/AP 主路径已切到 `run_vp_async_borrowed` + 事件驱动 reactor**（无 1 ms 兜底踢）；virtio-blk io_uring worker 完成时 signal `EventSignal`，reactor 在 `tokio::select!` 中 await（`blk_any_signal`） | 剩余：net/gpu 的完成 future 化（可选结构优化） |
| 进程沙箱（prepare/spawn/apply/tighten：mount ns、user/ipc/net ns、Landlock、cap drop、no_new_privs、seccomp） | 只有 `--seccomp` 的 opt-in denylist（`seccomp.rs`），无 namespace / Landlock / cap drop | 无文件系统边界、无 netns 隔离 |
| 多 VM 控制面（`WorkerHost` + per-worker 进程） | `serve`（默认隔离 leader，原 `--multi`）已有 control daemon + 每 VM `supervise`→`run` 两层子进程 + 每 VM 独立 `ingress.sock`（本次完成） | 层数多（leader→supervise→run）、控制面协议仍是 ad-hoc JSON |
| 设备 worker 进程化（OpenHCL 目前只做 TPM） | **P5 可选进程边界已实现**（`[sandbox] device_process = true`，Linux）：virtio-blk 的 io_uring worker 跑在 `ehyp blk-backend` 子进程（磁盘 fd / guest-kick / 完成 eventfd / 控制页 memfd / guest-RAM memfd 经 SCM_RIGHTS 传入，子进程 MAP_SHARED 同地址映射直接读写 guest RAM 与 used ring，父进程保留传输/MSI-X/中断）；virtio-net 的 host 侧后端（slirp + TCP forwarder + TAP）跑在 `ehyp net-backend` 子进程（SOCK_SEQPACKET 传 Ethernet 帧，网关 ARP/DHCP 仍在父进程以兼容 in-process 行为）。默认仍在进程内（延迟 + 20 OS 回归），TPM 仍是 swtpm 独立进程 | 已覆盖 blk/net 可切换；未做跨进程设备快照状态合并（子进程随 VM 生命周期存亡） |
| 快照 / 热恢复 | `snapshot.rs`（`EESNAP03`：BSP+AP、irqchip/PIT、设备状态含 AHCI/NVMe/xHCI/virtio/vhost-user、RAM）；q35 2 vCPU 实测可恢复；热重启已接入 `supervise` | 仅剩 leader 直接 fork `run` 减少一层（可选） |
| 点对点跨主机 mesh | 无 | 当前单机不需要 |

## 优先级列表

### P0 — 统一控制面 IPC（高价值 / 低成本 / 低风险）

**为什么**：ehyp 现在每加一个跨进程能力就新增一个 unix socket + 一套手写 NDJSON 解析（`agent.sock`、`supervise.sock`、`supervise` 的 control socket、多 VM 的 `ingress.sock`），没有统一的请求 id、取消、错误码和版本号。OpenVMM 的结论是"组件不直接调用、走统一 channel"，进程边界可后置——这正是 `serve --multi` 往"独立 control daemon"演进最缺的一层。

**做什么**：
- 新增一个小模块 `ehyp-ipc`（或 `vmm::ipc`）：
  - `Frame { id: u64, op: Op, payload: Vec<u8> }`，varint 长度前缀（与 `agent_reverse` 现有帧风格一致，或直接用 `prost` 已有依赖）；
  - `Op = Request(op, body) | Reply(id, ok, body) | Cancel(id)`；
  - 单连接多路复用（`id` 关联、每连接最多 N in-flight，`agent_reverse` 的 `next_id` 思路可直接复用）。
- 现有 socket 全部改成该协议的薄封装（`daemon/fork.rs`、`agent_service.rs`、`supervise`），保留 HTTP `/api/command` JSON 形状作为对外兼容层。
- `serve --multi` 的控制面统一走它，并加入 `vm_id` 维度与 `inspect` 操作。
- 不引入 mesh 的 Port/Node/`ChangePeer`/`Proxying`：单机静态拓扑不需要端口迁移。若未来有跨主机需求，再按 OpenVMM 的 `PointToPointMesh` 思路给同一套 `Frame` 加 TCP 传输即可。

**状态（已完成，2026-12-24）**：`cli/src/ipc.rs` 提供 `Frame`（`request/reply/error/cancel`）、`encode/read_frame/read_frame_async`、`call`、
`Client`（单连接多路复用：`send`/`send_with_id`/`take_reply` 按 id 重排缓冲/`cancel`）、`serve`（每连接 tokio task，handler 在
blocking pool 并发执行，回复可按完成顺序乱序发出，`cancel` 抑制已完成回复/跳过未开始请求，超 `MAX_INFLIGHT=64` 立即回 ERR）。
`serve --fork/--multi` leader 新增本地 `control.sock`（`daemon::serve_local_control`，payload 与 `/api/command` 完全同形，走同一
`dispatch`），`supervise.sock`/`run.sock` 新增 `inspect`（设备清单 + vCPU 采样 + vhost-user 状态），`--multi` 支持
`launch/list/state/inspect/stop/restart/agent`。单测覆盖帧编解码/错误/超大载荷/协议版本拒绝、多路复用乱序 id、取消后连接仍可用、
in-flight 上限 ERR、leader `control.sock` 的 ping/list/未知 vm_id ERR。pod 实测 `serve --multi` + unix `control.sock`：
launch vm1 → list → state(running) → inspect(设备/vCPU) → stop，guest 到 `BENCHREADY`。

---

### P1 — 设备 I/O 真正 async（性能收益最直接，已有骨架）

**为什么**：这是 `docs/async-rewrite.md` 已经立过的目标，也是 OpenVMM 最核心的架构收益：设备 IO 返回 `Future`/`IoResult::Defer`，VP 循环 `await` 完成而不是"踢出 KVM_RUN → 轮询 `poll` → 再进 KVM_RUN"。现状：BSP/AP 主路径已是 `run_vp_async_borrowed`，reactor 完全事件驱动（`tokio::select!`，无 1 ms 兜底踢），virtio-blk 的 io_uring worker + KVM ioeventfd/irqfd 是预取的异步路径；剩余只是把更多设备（net/gpu）的完成通知也做成 future await（见 `docs/remaining-work.md` P1-3）。

**做什么**（1/2 已完成）：
1. ~~把 BSP 主循环切到 `run_vp_async`~~ **已完成**：BSP/AP 都在 `vp::run_vp_async_borrowed`，reactor 用 `tokio::select!` 等 eventfd/future。
2. ~~`virtio_blk` 完成 future~~ **已完成（Round 18）**：io_uring worker 完成批次后 `EventSignal::signal()`，reactor 在 select! 里 await `blk_any_signal`；未改 `PollToken`（用可复用 `EventSignal`，语义等价且不需每 I/O 分配）。
3. `virtio-net`：TAP RX / forwarder 的 host→guest 数据到达由 `notify_wake` 改为设备完成 future。
4. virtio-gpu：帧拷贝同样走 defer 路径。
5. 每步后跑 20 OS smoke（至少 linux/freebsd/openbsd/netbsd/dragonfly/redox/hurd）防回归。

**验收**：HLT 空闲 guest 的 CPU 占用下降；virtio-blk 队列深度 > 1 时不再有"submit 后等下一次 run-loop 迭代"的延迟；无 1 ms 兜底踢。

---

### P2 — `supervise` 生命周期升级为 Worker 模型（热重启 / 可 inspect）

> **状态（部分完成）**：`inspect` 已实现（`daemon.rs`：`POST /api/command {"command":"inspect"}`
> 返回 running/paused、vCPU 最近采样的 RIP/CR3、PCI/virtio-mmio 设备清单、vhost-user 后端状态；
> pod 实测 Linux q35 列出 5 个 PCI 设备）。**热重启已实现**（`0b55094`）：`restart` 先让子进程
> 快照（`run.sock`），杀掉后以 `--restore` 重启并恢复；快照补齐 MSR（EFER/STAR/LSTAR/GS/FS/PAT/
> TSC…，跨进程恢复不再 double fault）；`net_forward` 恢复时发 RST 清旧连接。pod 实测 Linux 热重启
> 恢复到 login、ping 正常；快照保存 forwarder 活跃连接，恢复后发 RST + 在 paused 期间 pump 设备 +
> resume 时 kick BSP，pod 实测 5/5 次 agent 约 4 秒自动重连（`/proc/uptime` 24.8→27.3，热恢复非冷启动）。
> pause/snapshot 等待改为 condvar（`pause_cv`），无固定 5 ms sleep-spin。快照补采 KVM clock /
> `IA32_TSC_DEADLINE` MSR，HALTED vCPU 恢复为 RUNNABLE 并重装 MSR。`kvm-boot` 已加入 microvm 热重启
> 回归（`scripts/ci-hot-restart.sh`：hot:true、guest tick 从 3 续到 4、无 fault、非冷启动）。
> **已知**：microvm 恢复后依赖 `sleep` 的 guest 定时器未重新装载（q35 整机正常，忙循环正常）。
> **未做**：leader 直接 fork `run` 减少 supervise 层。

**为什么**：OpenVMM 的 `Worker` 有 `Parameters/State` 和 `Stop/Restart/Inspect`，OpenHCL servicing 依赖它做"不重启 VM 的热更新"。ehyp 已把 `restart` 接上快照/恢复（多 vCPU + irqchip/PIT + 设备状态，`0b55094`/`02ef7ee`），并补了 `inspect`；剩余架构差是 leader→supervise→run 两层进程与 ad-hoc 控制面协议。

**做什么**：
1. **先统一进程层数**：现在 `serve --multi` 是 leader → `supervise` → `run` 三层；可让 `run` 直接支持 supervised 模式（由 leader 直接 fork/exec，`supervise` 降级为兼容入口），减少一层 PID 与 socket。
2. **`restart` 改为 save→respawn→restore**：把 `snapshot::request_save`/`request_load` 接到 `supervise` 的 `restart` 上（先做单 vCPU、无显示设备的 microvm），崩溃重启也保留最后状态。
3. **`inspect` 操作**：`agent`/`state` 之外返回设备列表、队列状态、每个 vCPU 的 RIP/HLT 状态（现有 `debug_snapshot` 已提供）。
4. **逐设备 worker 化（可选，先 TPM）**：OpenVMM 目前也只把 TPM 放独立 worker 进程；ehyp 的 TPM 已是 swtpm 进程，只需把它登记为 worker 并在 `inspect` 里可见；随后若有安全/可靠性需求再把 `virtio_blk_worker` 进程化（复用 `SCM_RIGHTS` 传 eventfd/memfd，`libc` 已有）。

**验收**：`POST /api/command {"command":"restart","vm_id":"x"}` 后 guest 从暂停点继续（RAM+vCPU 状态保留）；`inspect` 返回设备与 vCPU 状态；崩溃时 leader 不重启 VM 也能恢复其最后快照。

---

### P3 — 把 `run` 子进程关进沙箱（安全收益 > 性能）

> **状态（部分完成）**：已实现 `[sandbox] strict = true`（`sandbox.rs`）：`no_new_privs` + Landlock
> 文件系统边界（只读系统路径/KVM 节点，只写 work_dir/serial_log/磁盘/vars/显式配置目录）+ seccomp
> denylist，在 `run` 单线程启动阶段（以及 `serve` 进程内 VM 路径在 spawn 工作线程前）应用，strict
> 失败即中止。pod 实测（ABI 4）：Linux 2 vCPU 正常到 login，`/etc/passwd` 读取被内核 EACCES 拒绝，
> work_dir 可写；`serve` 路径日志确认 Landlock+seccomp 已装且 agent ok。已接入 smoke
> （`EHYP_SANDBOX=1` / workflow `sandbox` 输入）用于全 OS 回归，`kvm-boot` 也常驻一步 microvm
> strict sandbox 启动测试（kernel/initrd 已加入 Landlock 只读白名单）。**未做**：mount/net/user namespace
> 隔离（pod 无 CAP_SYS_ADMIN，`unshare -m/-n` 返回 EPERM）；需要时由宿主用 `unshare` 包装。

**为什么**：OpenVMM 的 `sandbox` 明确分四步：控制进程 `prepare` → PAL 建 namespace → worker 侧 `apply`（mount ns + tmpfs + bind mounts、user/ipc/net ns、Landlock、cap drop、no_new_privs、seccomp）→ 可选 `tighten`。ehyp 当前只有 `--seccomp` 的 opt-in denylist（`seccomp.rs`），一个 VM 的 bug 或恶意设备路径可以读宿主任意文件、甚至共享宿主网络栈。

**做什么**：
1. 新增 `[sandbox]` 配置节（opt-in，默认关，避免干扰 20 OS 回归）：`strict = true` 时 `serve --multi` 的子 VM 进程用 `prepare→some sandboxing`：
   - **mount namespace**：tmpfs 根 + 只读 bind `/dev/kvm`、`/usr/share/OVMF`、`/usr/share/seabios`、`/usr/share/seabios/vgabios*`；磁盘/固件/vars/共享目录按配置逐项 bind；其余不可见。
   - **net namespace**：每个 VM 独立 netns——`docs/network.md` 的 density mode B（`br-ee<id>` / `ee<id>tap` / `172.30.<id+1>.0/24`）从此由内核隔离，连网段冲突和 MAC 冲突都不必手工分配。
   - **Landlock + cap drop + no_new_privs**：补文件系统边界；KVM 所需的 `/dev/kvm` fd 与 `CAP_NET_ADMIN` 仅在需要 TAP 的 guest 上保留。
   - **seccomp**：保留现有 denylist，只增量收紧；OpenVMM 也强调 denylist 不是完整隔离（KVM ioctl 面太大），不要追求 allowlist 以免误杀。
2. **worker 侧 `apply` 必须在单线程启动阶段**（`run` 进入 vCPU 线程前），与 OpenVMM 一致；失败直接 `EXIT_SANDBOX_FAILED`，不降级重试。
3. 与非沙箱路径共享同一 `MachineConfig`，只根据 `[sandbox]` 走 `prepare`。

**验收**：`[sandbox] strict = true` 下 Linux/NetBSD/OpenBSD 各一例仍到 login（`run_one.py` 可加开关验证）；故意读取宿主 `/etc/passwd` 的 guest 路径返回 `EACCES`/`ENOENT`；`dhclient`/TAP 场景在独立 netns 内正常。

---

### P4 — 状态快照补全（为 P2 与迁移铺路）

> **状态：已完成（v3，`02ef7ee`）**：多 vCPU + irqchip/PIT + 设备状态 + vhost-user 设备
> 状态（quiesce/resume、DEVICE_STATE）+ PCI 设备 BAR/command。
### P5 — 设备进程隔离扩展到 virtio-blk / net（**已实现可选边界**）

- **状态（2026-12-24 完成）**：`[sandbox] device_process = true`（默认 off，Linux）把两个设备的数据面后端移到子进程：
  - **virtio-blk**（`virtio_blk_worker::spawn_process` / `ehyp blk-backend`）：共享 `service_ring` io_uring 引擎；父进程通过 `SOCK_SEQPACKET` + `SCM_RIGHTS` 传磁盘 fd、kick eventfd、完成 eventfd、控制页 memfd（`used_seq`/`acked_seq`/`direct_irq`）、guest-RAM memfd；子进程用 `MAP_SHARED|MAP_FIXED` 在父进程相同 HVA 映射 guest RAM 直接完成 IO 并写 used ring，完成经控制页/eventfd/可选 direct irqfd 通知父进程。PCI（modern/transitional）与 mmio 两条路径都接。
  - **virtio-net**（`net_backend::spawn_process` / `ehyp net-backend`）：slirp + TCP forwarder + 可选 TAP 及其 reader 线程全在子进程；父子用 `SOCK_SEQPACKET` 传 Ethernet 帧；父进程只保留 virtqueue 传输/中断和网关本地 ARP/DHCP 应答（与 in-process slirp 行为一致）。guest RAM 走 memfd（`device_process` 时 anonymous 自动切 memfd）。
  - guest RAM：`device_process` 时匿名内存自动改用 memfd（不改用户配置）。
- **实测（kvmdev-async）**：q35+OVMF FileOS Linux `login=1`，日志同时有 `pci net backend running in isolated child process` 与 `pci blk backend running in isolated child process`；microvm 双后端子进程启动、`BENCHREADY`；`vun-initrd.cpio.gz` 下 `ping 10.0.2.2` 2/2 0% loss；真实 TAP 模式（`vun-tap0`）`ping 10.0.3.1` 2/2 0% loss；`ipc_fd` 单测覆盖 SCM_RIGHTS 传 fd + 无 fd payload。workspace 全过、release 0 warning、Windows check 通过。
- **代价/边界**：每次 I/O 多一次进程/调度跳转，默认仍在进程内（延迟 + 20 OS 回归敏感）；子进程生命周期随 VM，不参与快照状态合并；带 virtio-iommu 的 blk 保持线程 worker。
- 参考 OpenVMM `chipset_device_worker` 的代理形状：主进程保持 MMIO/PIO/PCI config，guest 内存用共享 memfd，资源用 `SCM_RIGHTS`；后续可把 worker 状态并入 P4 save/restore。

---

## 明确不借鉴的部分

| OpenVMM 设计 | 不借鉴原因 |
|---|---|
| `mesh` / `mesh_protobuf` / `mesh_process` / `mesh_remote` 全套 crate + 自定义 `MeshPayload` derive | 为 Windows ALPC / handle 和动态端口迁移设计；ehyp Linux-only、单机、静态 leader→child 拓扑，自研轻量帧即可 |
| `Port` 迁移、`ChangePeer`/`Proxying`、跨进程 fd 传递通用引擎 | 没有端口搬家场景；若未来跨主机，用同一 `Frame` 加 TCP 传输（`PointToPointMesh` 思路）即可 |
| ttrpc / gRPC 控制面 | ehyp 的 HTTP `/api/command` + unix socket 已够用，客户端（easy-vm-filemod、easy-hypervisor-vm）已适配 |
| OpenHCL paravisor / VTL2 / sidecar / PIP（机密计算形态） | 把 VMM 放进 guest 的产品形态，与 ehyp 的 host-side VMM + guest agent 不同层 |
| 全设备 worker 进程化 | OpenVMM 自己目前也只做 TPM；延迟与复杂度收益不匹配 |

### Live migration（已完成，2026-12-24）

- `migration.rs` + `Vm::get_dirty_log`（KVM `KVM_GET_DIRTY_LOG`）+ `MEM_LOG_DIRTY_PAGES`：源端全量 RAM 一遍 →
  按 KVM dirty bitmap 周期预拷贝（阈值 1024 页 / 最多 20 轮）→ 停发 pause + 等 AP park + 最终脏页 →
  meta-only EESNAP06（`SaveMeta`，不含 RAM）→ 目的端 ack；目的端 `run --migration-listen unix:/sock` 建暂停 VM，
  收页写入 RAM、`LoadMeta` 恢复 vCPU/irqchip/PIT/clock/设备状态后 resume。控制面：run ctrl-sock
  `{"command":"migrate","endpoint":"unix:/path"}`。实测 microvm 256MiB：downtime 25-30ms、meta 7.5KB、终轮 45-91 页，
  目的端 tick 3→9 连续无 fault。**块设备**：快照/迁移前 virtio-blk 异步后端 quiesce（排空在途 I/O + 已发布 avail
  并 park），恢复时推送队列几何 + packed 游标 + 未确认完成标志，修复恢复后磁盘请求挂死；Ubuntu 24.04 q35 login 点
  live migration（2 轮预拷贝、25-30ms 停机）目的端可进 shell。packed 协商后同步把队列布局推给异步后端，worker 私有 Ring
  的 packed 游标持续同步到共享快照位置，早期启动点快照恢复也能重新挂载 ext4 根盘。未接 vhost-user `SET_LOG_BASE`/`SET_LOG_FD`
  （in-process 设备状态可迁移）。

## 一页结论

1. **先做 P0（统一 IPC）**：把 `serve --multi` 控制面、`supervise`、`agent.sock` 收敛到一套帧协议，再加 `inspect`；这是后续所有架构工作的地基。
2. **P1（设备 async）已在半路**，收益最直接，优先把 `run_vp_async` 主路径 + virtio-blk/net defer 打通。
3. **P2/P3（Worker 热重启、沙箱）** 是"多 VM / 多租户"体验的分水岭，但必须 opt-in、逐步验证，不能影响 20 OS 回归。
4. **P4（快照补全）** 是 P2 的前提；**P5（设备进程化）** 只对 TPM/块设备按需做。
5. mesh 的**思想**（typed channel、进程边界可后置、worker 生命周期、prepare/apply 沙箱）值得抄；mesh 的**实现**不值得移植。
