# evio 后续计划（最终版）

状态：生效中（2026-12-26）。对应分支：easy-hypervisor `feat/evio`、easy-vm-virtio
`feat/darwin-gpu`、easyvm-windows `main`、easyvm-macos `main`。

## 0. 总目标与不变量

用 evio-channel（控制面）+ evio-shmem（数据面）把 **8+2 设备**（blk / net / serial / rng /
balloon / gpu / input / snd + evio-channel / evio-shmem）统一到一套 evio 体系，同时保留标准
virtio 兼容路径。

不变量（任何阶段都不能破坏）：

1. **设备类别固定 8+2**，不新增设备类别。
2. **协议语义保持标准 virtio**：标准驱动（不装 evcore）必须始终能工作；evio 扩展只在
   device-specific feature bits（word-1 bit 52..54：`EVIO_MANAGED` / `EVIO_SHMEM` /
   `EVIO_HOST_EVENTS`）协商后启用；标准 config 字段与长度语义不变，扩展字段只追加。
3. **eHyp 的 `[virtio] evio_offer` 默认关闭**（纯标准 virtio）；开启后标准设备在 word-1 提供
   evio 扩展位。
4. **所有驱动集中在 `crates/virtio-core`（guest 侧）与 `crates/easy-hypervisor-vmm`（host
   侧）**；8 个设备不各自发明私有通道/协议；shim 只做 OS 适配（PCI 匹配、内存映射、回调）。
5. **控制面只走 evio-channel，数据面只走 evio-shmem**；不再使用文件系统/批处理轮询/临时
   文件式伪实现。
6. **快照必须覆盖所有设备状态与共享窗口**；格式带版本号；拓扑不匹配拒绝恢复。
7. 所有工作先在 `sandbox/evio-dev` pod 内完成，每阶段在实机（Linux/Windows/macOS/FreeBSD
   可得时）验证并留证据。

## 1. 已完成（作为后续基线）

### easy-hypervisor `feat/evio`

- `3c8d1b6` / `2fe0fd7`：EVRP 全面走 evio-channel（`listen = "evrp:"` 进程内桥）；删除反向
  easyvm-agent（`agent_reverse.rs` / `guest_agent.rs` / protobuf / `--agent-listen` 仅 no-op）。
- `0660840`：EVRP `/exec` 支持 cwd/env。
- `76a549e`：快照完整性
  - evio-channel `snapshot_state/restore_state`：队列游标、每 channel 的 credit/seq/gen/缓冲、
    rx_pending、next_gen；恢复时重连仍打开的 host 流（socket 不重放语义）。
  - evio-shmem `snapshot_state/restore_state`：队列、计数、last_notify + **共享窗口内容**（窗口
    在 KVM slot 32，不在 guest RAM region 内）。
  - virtio-gpu 快照补 2D 资源表与 scanout framebuffer；兼容旧 blob。
- `5ab6077`：`serve --standalone --restore <snap>` 支持初始 VM 恢复。
- `2092a29`：双模 feature offer（word-1 bit 52..54）+ `[virtio] evio_offer` 配置项。
- 单测：`cargo test -p easy-hypervisor-vmm` 465 passed + 11 fuzz passed。
- 实机（Linux initramfs + q35 内核直启）：`snapshot → kill → serve --restore → EVRP /healthz
  + /get` 返回快照前写入的文件（`SNAP_RESTORE_TEST PASS`）；`[virtio] evio_offer=true` 下
  原生 `virtio_pci`/`virtio_blk` 仍绑定并识别 `vda`（`EVIO_OFFER_NATIVE_TEST PASS`）。

### easy-vm-virtio `feat/darwin-gpu`

- `b39f9df`：所有设备驱动 wanted mask 加入 `EVIO_ALL`（bit 52..54）。
- `40833d5`：EVRP `/put` 分块写入只在 offset==0 截断（Darwin `O_TRUNC` / Windows
  `FILE_OVERWRITE_IF` 修复）。
- `884085c`：Windows evcore `w_proc_spawn` cwd 格式化修复 + svc.log。
- `9adcf8b`：重建 `evcore_exec.exe`。
- `3a9204f` / `b1f3122`：Darwin `EvBlkDriver`/`EvNetDriver` 打开 IOPCIDevice 后再映射 BAR
  （诊断日志已回滚）。
- `765b4b9`：Darwin `evnet` personality 匹配 transitional ID `0x1000`（ehyp virtio-net 用
  1af4:1000）+ 现代 `0x1041`。
- `7b4edc0`：**Linux `evcore.ko` 新增 evio-channel（106a）EVRP + evio-shmem（106b）驱动**；
  实机验证 EVRP `/healthz` `/info` `/put` `/get` `/list` `/exec` 全部工作，
  `EVIO_SHMEM_TEST PASS`。
- Windows 11 25H2 实机（val-win48）：EVRP `/healthz`、`/exec`（cwd/env/exit/stderr/长输出/
  多行/超时 -9）、evgpu 绑定渲染（val-win45）已验证。
- macOS 实机（val-mac14-ey）：新 `evcore.kext`（清除旧 AuxKC/LE 后由 OpenCore 注入）确认
  `evblk0/evblk1` 注册；EVRP/evio/shmem/EvGpu 正常。

### 已知未闭环

- macOS `EvNetDriver` 绑定尚未在实机上确认（0x1000 匹配修复已提交、kext 已构建）；
  evblk 多实例 + EVRP 并发时 EVRP `/exec`/`/get` 会卡（`sEvHal`/`sCoreLock` 共享）。
- Windows 正式 PnP/StorPort/NDIS/HID/snd 驱动、`/set_display` 走 DMM 未实现。
- FreeBSD `evcore.ko` EVRP 仍走 virtio-serial（未迁 evio-channel）；pod 内无 FreeBSD 镜像。
- evio 控制通道协议（HELLO/CAPS、DISPLAY_SET、VOLUME_ADD/REMOVE、SNAPSHOT_PREPARE/RESUME、
  STATS）与 evio-shmem 窗口上层协议未实现（仅 self-test）。

## 2. 后续阶段与优先级

| 优先级 | 阶段 | 内容 | 出口条件 |
|---|---|---|---|
| **P0** | Phase A：macOS 闭环 | 修 `EvBlkDriver` 多实例共享 `sEvHal`/`sCoreLock` 导致 EVRP 卡顿（每实例独立 HAL 上下文/锁拆分）；确认 `EvNetDriver` 绑定（0x1000/0x1041）并出现 `en*`，`/dev/evblk*` 与 `en*` 同时可用；`/exec` 可用 | 串口/ioreg 显示 evnet 已绑定、EVRP `/exec` 正常 |
| **P0** | Phase B：Windows 正式驱动 | `evblk`（StorPort/KMDF）、`evnet`（NDIS 6.x）、`evinput`、`evsnd`、`evrng`/`evballoon` 的 PnP INF + 签名；`EvGpu` 保留 KMDOD 并接入控制面 | Windows 11 上 4 类设备为真正 PnP 设备（`pnputil /enum-devices` 可见、读写/收包工作） |
| **P0** | Phase C：FreeBSD | `evcore.ko` 把 EVRP 从 virtio-serial 迁到 evio-channel（106a）+ evio-shmem 自测；把 `probe` 优先级/`modevent` detach 保持；能获取 FreeBSD 镜像时实机验证 | 有镜像时 EVRP over evio 实机通过；无镜像时至少模块编译 + 代码路径验证并标注 |
| **P1** | Phase D：evio 控制通道 | `evio_ctrl.rs`（guest）/ host 控制分发：HELLO/CAPS、DISPLAY_SET/ACK、VOLUME_ADD/REMOVE、PORT_ADD/REMOVE、SNAPSHOT_PREPARE/RESUME、STATS；与 `evio_offer` 绑定（仅协商 `EVIO_MANAGED` 后启用）；`/set_display` 在 Windows 走 DMM 正规流程 | 协议冻结进 `docs/evio-devices.md`；Linux/Windows/macOS 控制消息收发与 `/set_display` 实机通过 |
| **P1** | Phase E：evio-shmem 上层协议规格 | 窗口布局（header + descriptor ring + 数据区 + credit）、消息语义、错误码、版本协商、快照/多 VM 共享语义（窗口独立 region 或文件后端重建，突破 1GiB blob 限制） | 规格文档 + `evio_shmem_abi.h` 冻结，单测（编解码/边界）通过 |
| **P2** | Phase F：evio-shmem 数据面实现 | host 描述符消费/批量/credit；guest 四系统窗口映射（Darwin `IOMemoryDescriptor::withPhysicalAddress`、Windows `MmMapIoSpace`/MDL、Linux `ioremap`、FreeBSD `pmap`）；迁移顺序：先 blk I/O 与 GPU 帧缓冲，再 VM 间网线共享 window，最后 EVRP `/put`/`/get`（保留 channel 回退） | 大文件/帧缓冲零拷贝路径通过；回退路径可用；快照/热插拔语义验证 |
| **P2** | Phase G：evio-blk 多卷与热插拔 | 稳定控制器 + 卷表（device config/control queue）；`VOLUME_ADD/REMOVE` 由 evio-channel 通知驱动；驱动调用 OS 块设备注册/注销 API（Linux `add_disk/del_gendisk`、Windows StorPort LUN PnP、macOS `IOBlockStorageDevice` attach/detach）；快照保存卷表 | 至少 Linux + Windows 上卷热插拔实机通过；原生驱动仅看到默认卷 |
| **P2** | Phase H：统一的设备级热插拔模型 | 按设备类型定义动态子实体（网卡端口/队列、串口 port、辅助输入/音频流）；稳定 PCI 拓扑，不走 xHCI/ACPI 热插拔；OS 原生注册/注销；GPU/系统盘/控制设备不支持热拔 | 事件协议 + 至少网卡端口热插拔在 Linux/Windows 上实机通过 |
| **P3** | Phase I：性能与工具 | 给 evio-channel/shmem 接 KVM ioeventfd/irqfd 与批量 doorbell；GPU dirty-rect 真正实现 rect/offset；evio-channel 小包合并与事件驱动读；控制面 `STATS` 暴露 vmexit/拷贝字节/延迟；快照前 quiesce | 前后对比数据（EVRP 延迟、blk 吞吐、显示 FPS/拷贝字节） |
| **P3** | Phase J：烤盘/CI/文档收尾 | ghcr 驱动包随各系统驱动更新（`drivers-windows.tar` / `drivers-darwin.tar`）；`easyvm-windows` / `easyvm-macos` 烤盘 smoke 加 EVRP + evio 验证；CI 单元/端到端；文档同步（`docs/evio-devices.md`、shim README、`evio-windows-macos-bake.md`） | 全量烤盘通过 + CI 绿 |

## 3. 关键设计决定（已定，不反复）

1. **evio 不是替代标准 virtio 协议**：标准 virtio 作为兼容/回退路径永久保留；evio 扩展通过
   `EVIO_MANAGED`/`EVIO_SHMEM`/`EVIO_HOST_EVENTS` 协商启用。native 驱动看不到扩展位时设备行为
   与标准 virtio 完全一致。
2. **PCI 身份共用，不做“完全分离的设备模型”**：同设备双模；可选 `evio_ids = true` 变体留给
   “始终装我们驱动”的场景，不维护第二套设备实现。
3. **热插拔走卷/端口层**（稳定控制器 + 动态子实体 + evio-channel 控制事件），不走 PCI 热插拔
   或 xHCI/EHCI。
4. **evio-shmem 窗口按 ring buffer 循环使用**，不整文件装入；默认 16 MiB（范围 1..=4096 MiB），
   大窗口需要独立快照 region 或 `path` 文件后端重建（当前 `snapshot_state` 仅在 ≤1 GiB 时把
   窗口拷入 blob）。
5. **快照语义**：暂停 → 保存设备状态 + RAM（+shmem 窗口）→ 恢复；外部 socket 不重放（evio-channel
   恢复时重连，guest 协议层自行重新同步；`evio_evrp` 的 EVRP 会话要求快照前无 in-flight 请求）。
6. **FreeBSD/Linux 的“原生驱动让位”**：现有 `device_release_driver`（Linux）/`BUS_PROBE_SPECIFIC`+
   `modevent` detach（FreeBSD）保留；不依赖 OS 屏蔽策略的 evio 专属 ID 仅作为可选变体。

## 4. 每阶段验收方式（证据要求）

- 单元测试：`cargo test -p easy-hypervisor-vmm`、`cargo test`（easy-vm-virtio）、shim 侧脚本。
- 实机：
  - Linux：`shims/linux-initramfs` 或 `evcore.ko` + q35/appliance；
  - Windows：val-win 盘副本（testsigning，`pnputil /enum-devices`、EVRP `/healthz`/`/exec`）；
  - macOS：val-mac14-ey 盘副本（OpenCore 注入/清旧 AuxKC，`ioreg`、`ls /dev/disk*`、`ifconfig -l`）；
  - FreeBSD：有镜像时用 qemu/ehyp 直启，无镜像时记录为受限项。
- 每个阶段结束：提交并推送对应 repo 分支，更新 `docs/evio-devices.md` / `shims/*/README.md` /
  `/work/docs/evio-windows-macos-bake.md`（本地工作记录）。

## 5. 风险与对策

- **macOS 驱动绑定/并发**：AppleVirtIOPCITransport 先占 IOPCIDevice；当前靠 OpenCore 注入 + 清
  旧 AuxKC 生效；多实例共享 `sEvHal`/`sCoreLock` 会卡 EVRP，需按实例拆 HAL/lock。若 AuxKC 无法
  在盘内重建（缺 KDK），烤盘流程用 OpenCore 注入 + 不保留 L/E 旧 kext。
- **Windows 驱动工作量/签名**：先 blk/net，再 input/snd；保持 testsigning 流程，正式发布再走
  EV 签名；`/set_display` 必须走 DMM（禁止设备侧热插拔脉冲）。
- **evio-shmem 大窗口/多 VM 共享**：规格阶段先定“独立快照 region/文件后端重建”和 host 侧
  描述符验证，避免越界/快照不一致。
- **evio 控制协议与标准 virtio 冲突**：扩展字段只追加、feature 位在 52..54（高于 Linux
  `VIRTIO_TRANSPORT_F_END=42`）；每次加字段都做原生驱动回归（Linux/Windows/macOS）。
- **FreeBSD 环境缺失**：提前确认镜像/内核树；必要时把 FreeBSD 实机验证列为依赖项并明确阻塞点。

## 6. 立即下一步

1. Phase A：在 val-mac14-ey 上完成 `EvNetDriver` 绑定验证（用 0x1000 匹配的新 kext，避免旧
   AuxKC/LE 干扰），并修复 `sEvHal`/`sCoreLock` 多实例并发，使 `/dev/evblk*` 与 `en*` 同时可用、
   EVRP `/exec` 稳定。
2. Phase B：开始 Windows `evblk` StorPort 驱动骨架 + INF（复用 `shims/windows/evgpu` 的 GNU ld +
   PE 归一化签名流程），同时规划 `/set_display` 的 evio 控制消息。
3. Phase C：在 `shims/freebsd/evcore.c` 增加 evio-channel 探测/初始化与 `virtio_rpc_init` 迁移，
   先保证编译通过；有镜像后实机。
4. Phase D/E：把控制通道协议与 shmem 窗口协议冻结进 `docs/evio-devices.md` 并实现编解码单测。

## 7. 文档索引

- `docs/evio-devices.md`：evio-channel / evio-shmem 协议与配置、EVRP 桥。
- `shims/darwin/README.md`、`shims/windows/README.md`、`shims/linux/README.md`、`shims/freebsd/README.md`：
  各 OS shim 构建/加载/验证。
- `shims/windows/evgpu/README.md`：EvGpu KMDOD 与 GNU ld/PE 归一化/签名说明。
- `shims/windows/evcore_exec.c` + `evcore_exec_abi.h`：Windows EVRP EXEC 控制设备 + 服务。
