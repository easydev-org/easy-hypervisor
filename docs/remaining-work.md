# 剩余工作清单与优先级（2026-12）

> 本文件汇总 easy-hypervisor 当前**尚未完成**的工作，作为后续排期依据。已完成项见各自设计文档
> （`docs/vhost-user-design.md`、`docs/virtio-family-plan.md`、`docs/openvmm-architecture-priority.md`、
> `docs/ch-reuse-plan.md`、`docs/async-rewrite.md`）。
>
> 最近一轮已完成（供对照，不再列入剩余）：
> - SMP 修复（ACPI 绝对指针 blob，`38fbcc9`）
> - 快照 v3（多 vCPU + irqchip/PIT + 设备状态，`02ef7ee`）
> - vhost-user V0–V5（协议修复、per-VM 内存表、后端消息/重连、快照 quiesce、直接 irqfd、
>   vhost-user-blk/fs、virtio-iommu IOTLB 转发，`f813e77`…`2ebba2f`）
> - xHCI capability 链（`a687281`）、virtio-blk 队列上限（`b6c6e3b`）

---

## P0 — 必须先做：回归验证（低工作量、阻塞后续判断）

| # | 事项 | 现状 / 依据 | 验收 |
|---|---|---|---|
| R1 | **全量 smoke 回归（23/23）** | 自 SMP（`38fbcc9`）以来只跑了单测和针对性 pod 实测，**未触发全量 smoke**。涉及改动面大：ACPI 绝对指针 blob、快照 v3、`allocate_guest_memory_with_map`（memfd/hugetlbfs 路径）、直接 irqfd 路由表、virtio-blk/fs/net 配置校验。 | 触发 `smoke.yml`（`POST /repos/easydev-org/easy-hypervisor-vm/actions/workflows/smoke.yml/dispatches`，body `{"ref":"main"}`），确认 23/23 全过；至少单独确认 `linux`、`microvm-linux`、`solaris`、`illumos`、`freebsd`、`openbsd`、`netbsd`、`dragonfly`、`reactos`、`hurd`、`bliss`。 |
| R2 | **Bliss / Hurd / ReactOS 专项回归** | 约定必须完成回归的三个 OS；快照/中断/设备校验改动都可能影响。 | 三个 manifest 各自 smoke 通过；Bliss 桌面/Android 启动、Hurd runlevel、ReactOS 到桌面无新 watchdog/超时。 |
| R3 | **清理/核实 `timer_tick_us` 与 1ms 兜底踢** | `machine_run.rs` 的 reactor 注释仍写“1 ms 兜底踢”，实际 `bafd` 分支已是 `tokio::select!` event-driven；但非 split 模式下 `timer_tick_us > 0` 仍会起 `ehyp-timer-kick` 线程周期踢 BSP（ReactOS 依赖它做时钟校准，不能盲删）。 | 明确哪些 OS 依赖周期 kick；把注释与实现对齐，或改成按需（如仅 ReactOS/非 split 时开启）并用 smoke 验证。 |

---

## P1 — 之前确认优先级清单中的剩余三项

### P1-1 第 3 项：virtio-net slirp 补齐（UDP/DNS/ICMP 出站 + 任意端口转发）

- **状态（已实现，`7dd3928`）**：`slirp.rs` 增加 UDP 会话表（每个 guest 源端口一个宿主 UDP
  socket，60s 超时）、DNS 重写（10.0.2.3:53 → /etc/resolv.conf 或 `[network] dns`）、ICMP echo
  （网关/本地应答，非网关经 unprivileged ICMP socket 转发）；`net_forward.rs` 支持多个静态
  TCP 转发；`[network] forward = ["tcp:8080:127.0.0.1:80", "udp:5353:..."]` 已接入 q35/microvm。
- **设计决定（不再新增 NAT/tap 模式）**：不实现 QEMU `-netdev user` 的独立“NAT 模式”或 VMM 内
  bridge/NAT——`in-process`（slirp）就是唯一用户态 NAT；`vhost-user-net` 是高性能/可插拔路径；
  现有 `tap`（microvm `[network] tap/up`，仅透传、IP 服务在宿主）保留为可选，不再扩展。
- **要做什么**：
  1. UDP 出站：把 guest 发往 10.0.2.2/外部的 UDP 数据报经宿主 UDP socket 发出，回包重新封装回
     guest；NAT 表（guest src port -> host socket）与超时回收。
  2. DNS：10.0.2.3:53 的查询转发到宿主 resolv.conf 的 DNS（或 `[network] dns` 配置），支持
     A/AAAA/CNAME，处理截断/TCP fallback（可选）。
  3. ICMP：echo request（ping 网关/外网）应答或转发；至少 10.0.2.2 应答，外网可用 unprivileged
     ping socket（SOCK_DGRAM/IPPROTO_ICMP）失败时降级为仅网关应答。
  4. 任意端口转发：`[network] forward = ["tcp:8080:127.0.0.1:80", "udp:5353:..."]`，复用
     `net_forward` 的 host 侧连接逻辑，新增 UDP 版本；配置校验、与 agent 47590 默认转发共存。
  5. 测试：单测（帧构造/解析、NAT 表、DNS 响应）、`device_fuzz` 加畸形 UDP/ICMP 帧、pod 实测
     Linux guest `ping`/`nslookup`/`curl`（经转发端口）。
- **工作量**：中（约 1–2 天）。
- **风险**：pod 网络/权限限制（unprivileged ICMP、宿主 DNS 可达性）；必须保留现有 ARP/DHCP/TCP
  行为不变，避免 7 个 FileOS 的 agent 连接回归。

### P1-2 第 4 项：xHCI 命令补全（CA/Stop）+ EHCI/usb-storage 评估

- **状态（已实现 CA/Stop，`5958bce`）**：写 CRCR 的 CS(bit1)/CA(bit2) 会清 CRR 并产生 Command
  Completion Event：CA 产生在途命令的 `CC_CMD_ABORTED(25)` + `CC_CMD_RING_STOP(24)`；CS 产生
  `CC_CMD_RING_STOP(24)`（与 illumos `xhci_command_timeout` 一致）；单测覆盖两种事件序列。
- **EHCI / usb-storage 评估结论（不做）**：
  - 仓库中**没有 EHCI 模型**，`xhci.rs` 只建模 HID keyboard/tablet，**没有 USB mass-storage /
    bulk-only transport / SCSI 命令处理**；`hotplug` 目前只支持 microvm 的 virtio-blk（slot 6 +
    ACPI GED），q35 无 USB 存储热插拔 API。
  - filemod 的 usb-storage 热插拔是 QEMU-only（QMP `device_add usb-storage`）；23 个 smoke 都
    不依赖 USB 存储（用 virtio-blk）。
  - 因此单独实现 EHCI 没有意义（没有 usb-storage 设备模型，EHCI 也无设备可挂）；若要支持
    “q35 运行时换盘”，正确路径是 **PCIe virtio-blk 热插拔**（复用现有 virtio-blk + ACPI 热插拔
    事件），而不是补 EHCI + usb-storage。`xhci` 不置 PCD 是有意的（macOS Enable Slot 回归），
    不再改动。
- **要做什么**：
  1. xHCI CA/Stop：实现 CRCR CA 位处理、命令环停止事件（`CC_CMD_RING_STOP`）、在途命令中止事件
     （`CC_CMD_ABORTED`），并在 Stop Endpoint / Reset Endpoint 路径保证状态一致；补单测与
     illumos/Solaris 回归（它们对 xHCI 命令超时/中止最敏感）。
  2. 评估 EHCI：DragonFly 的 `xhci_intr` 依赖 `USBSTS.PCD`（QEMU/ehyp 均不置位），所以热插拔
     场景仍需 EHCI。若 filemod 的 usb-storage 热插拔 e2e 是必须的，则要么给 xHCI 正确置 PCD
     （并排查历史 macOS Enable Slot 循环），要么实现最小 EHCI 控制器；先给出结论与工作量评估。
  3. 评估 usb-storage：确认现有实现覆盖哪些 SCSI 命令、是否需要补 bulk-only transport /
     TEST UNIT READY / INQUIRY / READ(10) / WRITE(10) 等。
- **工作量**：xHCI CA/Stop 约 1 天；EHCI 或 usb-storage 视评估结果另计（可能 2–4 天）。

### P1-3 第 5 项：设备 I/O 异步化 + 去掉 1ms 兜底踢

- **现状**：已有 `vp.rs::run_vp_async*`、`defer.rs::IoResult::Defer/PollToken`、virtio-blk
  io_uring worker（eventfd 唤醒）、tokio reactor；但 BSP/AP 主循环仍走同步 `run_vp_with` 分发，
  只有 blk worker 用“线程 + eventfd”绕行；`machine_run.rs` 注释仍保留 1ms 兜底语义（实际代码
  已是 `tokio::select!`），`timer_tick_us` 周期线程仍存在（见 R3）。
- **要做什么**（与 `docs/openvmm-architecture-priority.md` P1、`docs/async-rewrite.md` 对齐）：
  1. BSP 主循环切到 `run_vp_async`（先单设备启用，其余继续同步 `Ok`，行为不变）。
  2. `virtio_blk`：io_uring 完成走 `PollToken::complete_read/complete_write` + `PollTokenWaiter`，
     VP 循环真正 `await`；移除兜底轮询。
  3. `virtio-net`：TAP RX / forwarder 的 host→guest 数据到达改为设备完成 future（替代
     `notify_wake()` + `pump_forwarder` 轮询）。
  4. `virtio-gpu`：帧拷贝走 defer 路径。
  5. 每步后跑关键 OS smoke 防回归。
- **工作量**：中–大（2–4 天，按设备拆步提交）。
- **验收**：HLT 空闲 guest 的 CPU 占用下降；virtio-blk 队列深度 >1 时无“submit 后等下一轮”延迟；
  无 1ms 兜底踢；现有 23/23 smoke 不变。

### P1-4 第 6 项：virtio 设备补缺（建议拆成 4 个子项）

| 子项 | 现状 | 要做什么 | 工作量 |
|---|---|---|---|
| **6a virtio-blk 多队列** | `virtio_blk.rs` 单队列，`CFG_NUM_QUEUES` 恒 0，未提供 `VIRTIO_BLK_F_MQ`；`VirtioPciBlk` 单 queue | 提供 `VIRTIO_BLK_F_MQ`、`num_queues` 配置（`[storage] queues`）、每队列独立 ring/cursor、io_uring worker 支持多队列（或每队列一个 worker）；补 config/feature 单测与 Linux `blk-mq` 实测 | 中（2–3 天） |
| **6b packed ring / EVENT_IDX** | `virtio_ring.rs` 仅 split ring；未提供 `VIRTIO_F_RING_PACKED` / `VIRTIO_F_EVENT_IDX` | 评估需求：Linux 默认可用 split；packed ring 需重写 ring walker，EVENT_IDX 影响中断抑制；建议先做 EVENT_IDX（较小），packed 按需 | 小（EVENT_IDX）– 大（packed） |
| **6c virtio-gpu 3D / 多 scanout** | 仅 2D，`MAX_SCANOUTS=1`，feature 仅 `EDID`，无 `VIRGL`/blob/UUID | 多 scanout（`MAX_SCANOUTS>1` + `GET_DISPLAY_INFO`/`SET_SCANOUT`/`RESOURCE_FLUSH` 多路 + VNC/截图选择）；3D 需先评估 virglrenderer 集成或改为 vhost-user-gpu（见 P2-2） | 中（多 scanout）/ 大（3D） |
| **6d virtio-fs 多队列/xattr / balloon stats** | fs 支持 1–4 队列、无 xattr（`FUSE_SETXATTR/GETXATTR/LISTXATTR`）；balloon 只有 base feature，无 `STATS`/`FREE_PAGE_HINT`/`REPORTING` | fs 增加 xattr 处理与多队列（已有多队列配置，确认/补测试）；balloon 增加 `VIRTIO_BALLOON_F_STATS_VQ`（stats 队列 + config `actual` 更新），可选 `FREE_PAGE_HINT` | 小–中（各 1–2 天） |

---

## P2 — vhost-user 后续（设计文档中标注的扩展）

### P2-1 通用 `vhost-user-device` 前端（建议优先，一次覆盖多设备）

- **现状**：`VhostUserFront` 已基本通用（握手、SET_MEM_TABLE、队列编程、kick/call、配置读写、
  重连、快照 quiesce、直接 irqfd、IOTLB 转发）。每个新设备只需薄壳。
- **做什么**：新增 `VhostUserGeneric`（配置 `device_id`、`num_queues`、`config_size`/初始 config、
  `socket`、`features` 过滤），配合 `[vhost_user.dev]` 或 `[virtio.<name>]` 配置，支持
  `vhost-user-snd`（id 25）、`i2c`（id 34）、`gpio`（id 38）、`spi`（id 45）、`crypto`（id 20）等
  无专用前端的设备；q35/microvm 接线、配置校验、单测（handshake/GET_CONFIG/快照）。
- **工作量**：小–中（约 150–250 行 + 测试）。

### P2-2 现有 vhost-user 设备能力补齐

| 事项 | 现状 | 做什么 | 工作量 |
|---|---|---|---|
| **vhost-user-net MQ** | `VhostUserNet` 固定 2 队列、`max_virtqueue_pairs=1`；q35 的 `[network] queue_pairs` 只对 in-process 生效 | 按 `queue_pairs` 建 `2*pairs+1` 队列，协商 `PROTOCOL_F_MQ`，config 填 `max_virtqueue_pairs`，与后端 `GET_QUEUE_NUM` 校验；测试 2 对队列 | 小（1 天） |
| **vhost-user-blk MQ** | 单队列（`VhostUserBlk::queues` 只有 1 个） | `VIRTIO_BLK_F_MQ` + 多队列 + `GET_QUEUE_NUM` 校验 | 小–中（1–2 天） |
| **vhost-user-fs DAX** | 无 DAX 共享内存 region | 增加 DAX window（共享内存 fd + `VIRTIO_FS_F_DAX`/`SHM` 配置，virtiofsd 需要）；先评估后端/guest 支持 | 中（2–3 天） |
| **vhost-user-gpu** | 无 | 前端只做 config/EDID/scanout 查询，数据面交 `vhost-user-gpu`（virglrenderer）；把 scanout 接回 VNC/截图；依赖宿主 virglrenderer 可用性 | 中–大（3–5 天） |
| **vhost-user-scsi** | 无 | 复用 `VhostUserFront` + `virtio_scsi_config` + event 队列；适配 SPDK/iSCSI 后端 | 中（2–3 天） |

### P2-3 协议与生命周期收尾

| 事项 | 现状 | 做什么 | 工作量 |
|---|---|---|---|
| **`PROTOCOL_F_DEVICE_STATE`** | 快照为队列边界语义，在途请求丢失 | 协商 `DEVICE_STATE`，快照时 `SET_DEVICE_STATE_FD`/`CHECK_DEVICE_STATE` 保存/恢复后端内部状态；不支持时保持降级语义并文档化 | 中（2–3 天） |
| **`PROTOCOL_F_GPA_ADDRESSES`** | `SET_MEM_TABLE`/`SET_VRING_ADDR` 传 HVA | 协商后按 GPA 传递（需后端支持；与 HVA 模式互斥），测试后端验证 | 小–中（1 天） |
| **live migration 脏页日志** | 无 `SET_LOG_BASE`/`SET_LOG_FD` | 若要支持跨进程迁移，需增加脏页日志内存与消息；当前设计非目标，按需评估 | 大（按需） |
| **真实后端 e2e** | pod 无 `vhost-device-net/blk/fs`、`virtiofsd`；仅有 Python 桩验证 net 控制面 | 在有后端的 CI/机器上补 blk/fs guest 挂载 smoke；或把桩升级为能转发以太网帧的最小用户态后端验证 net 数据面 | 中（环境依赖） |
| **fuzz 覆盖** | `tests/device_fuzz.rs` 未覆盖 vhost-user 新前端、IOTLB 消息 | 增加畸形消息/fd/截断 payload 的 fuzz，防 panic/泄漏 | 小（0.5–1 天） |

### P2-4 kernel vhost 可选路径

- `/dev/vhost-net`、`/dev/vhost-vsock`（后续 `/dev/vhost-scsi`/`vhost-blk`）：与 vhost-user 共用
  `QueueBackend` 抽象，无外部进程、延迟更低；pod/CI 无 `/dev/vhost-*`，应做 feature 开关 +
  自动回退到 in-process，不改变 guest 可见面。工作量：中（2–3 天，环境受限）。

---

## P3 — 其他既有规划文档中的未完成项

### P3-1 OpenVMM 架构借鉴（`docs/openvmm-architecture-priority.md`）

| 优先级 | 事项 | 现状 | 备注 |
|---|---|---|---|
| P0 | 统一控制面 IPC（typed channel / 请求 id / 取消 / 版本） | 多个 ad-hoc unix socket + NDJSON | 未做 |
| P1 | 设备 I/O 真正 async | 见 P1-3 | 未做 |
| P2 | `supervise` 升级为 Worker 模型（热重启 / inspect） | 仅崩溃冷重启 | 未做；依赖快照（已完成 v3） |
| P3 | `run` 子进程沙箱（namespace/Landlock/cap drop/seccomp） | 仅 opt-in seccomp denylist | 未做 |
| P4 | 状态快照补全 | **已做 v3（多 vCPU/irqchip/设备）**，文档需同步更新 | 文档更新 + 剩余设备（如 vhost-user `DEVICE_STATE`） |
| P5 | 设备进程隔离扩展到 virtio-blk/net | 仅 TPM 独立进程 + blk 线程级 worker | 未做（长线） |

### P3-2 Cloud Hypervisor 部件取舍（`docs/ch-reuse-plan.md`）

- 文档列出“应换 CH crate”的项（PCI 桥、virtio-pci transport、virtio-queue 适配、MSI-X 抽象、
  设备总线、KVM 封装、设备 IO 后端）与“应保留自研”的项（CPU 模型、PIT/PIC/IOAPIC、ACPI/MP/
  SMBIOS、机器定义、virtio-gpu/VNC/input、快照/agent/disk 等）。
- **需要先核对现状**：文档写于早期，其中“MSI-X 表嵌在 BAR0 0x4000（旧布局）”等问题已在后续
  修复（`virtio_pci_common.rs` 现在独立 MSI-X BAR；`VirtioPci<D>` 已泛化）。剩余实际工作主要是
  评估是否用 CH crate 替换 `pci.rs` 的 config/BAR 层与 `virtio_ring.rs` 适配层——属于**重构类**，
  非功能缺陷，优先级低于上面 P0–P2，建议在需要修 PCI/MSI-X 复杂 bug 时再评估。

### P3-3 异步改写（`docs/async-rewrite.md`）

- Phase 1 已完成；Next phases 的 5 项与 P1-3 完全对应（blk/net/gpu 异步、AP 路径、pause/stop/
  snapshot 走 `vp_yield`、逐步跑 boot matrix）。不再单列。

---

## P4 — 工程/文档杂项

| 事项 | 说明 | 工作量 |
|---|---|---|
| 编译 warning 清理 | `crates/easy-hypervisor-vmm` 约 80+ unused import/dead code warning | 小（0.5 天） |
| 文档同步 | `docs/openvmm-architecture-priority.md` 的“快照仅 BSP”已过时；`docs/vhost-user-design.md` 的 V4/V5 实测数据（延迟/吞吐对比）尚未补；`docs/async-rewrite.md` 进度 | 小 |
| 快照 v3 剩余设备 | PCI 设备状态目前覆盖 virtio blk/legacy/net/gpu/vhost-user；AHCI/NVMe/xHCI/e1000 等的 `snapshot_state` 仍为默认 `None`（`Devices::snapshot_state` 对这些设备不保存内部状态） | 中（按需） |
| 设备 fuzz 扩展 | 覆盖新增设备（vhost-user、virtio-fs/9p/scsi/pmem/mem、xHCI） | 小–中 |
| 性能基准 | vhost-user 直接 irqfd vs reactor 路径、virtio-blk io_uring 多队列吞吐、快照恢复时间 | 小–中（需要测量环境） |

---

## 建议执行顺序（汇总）

1. **P0**：全量 smoke 23/23 + Bliss/Hurd/ReactOS 专项回归（先确认基线）；核实/清理 `timer_tick_us`。
2. **P1-1**：slirp 补齐（UDP/DNS/ICMP + 任意端口转发）。
3. **P1-2**：xHCI CA/Stop；给出 EHCI/usb-storage 评估结论。
4. **P1-3**：设备 I/O 异步化 + 去掉兜底踢（按 blk → net → gpu 拆步）。
5. **P1-4**：virtio 设备补缺（先 6a blk 多队列，再 6d fs/balloon，再 6b EVENT_IDX/packed，最后 6c gpu 多 scanout/3D）。
6. **P2-1**：通用 `vhost-user-device` 前端；**P2-2**：net MQ / blk MQ / fs DAX；**P2-3**：DEVICE_STATE、GPA_ADDRESSES、真实后端 e2e、fuzz。
7. **P2-2（gpu/scsi）** 与 **P2-4 kernel vhost** 按需求/环境决定。
8. **P3/P4**：OpenVMM P0/P2/P3/P5、CH 重构评估、warning/文档/基准。

---

## 优先级矩阵（按 价值 × 紧迫 / 成本）

| 优先级 | 事项 | 理由 |
|---|---|---|
| **P0** | 全量 smoke + Bliss/Hurd/ReactOS 回归 | 近期改动面大，先确认 23/23 基线 |
| **P1** | slirp 补齐；xHCI CA/Stop；设备 I/O 异步化；virtio 设备补缺（blk MQ 优先） | 用户已确认清单的剩余项，直接提升 OS/网络/存储/桌面体验 |
| **P2** | 通用 vhost-user-device；vhost-user net/blk MQ、fs DAX；DEVICE_STATE/GPA_ADDRESSES；vhost-user-gpu/scsi；真实后端 e2e；fuzz | vhost-user 架构延伸，按后端生态与需求投入 |
| **P3** | OpenVMM P0（控制面 IPC）、P2（Worker 模型）、P3（沙箱）、P5（设备进程隔离）；CH crate 重构评估 | 架构长期收益，非紧急功能 |
| **P4** | warning、文档同步、快照剩余设备、fuzz 扩展、性能基准 | 工程卫生与测量 |
