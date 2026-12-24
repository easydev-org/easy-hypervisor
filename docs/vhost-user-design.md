# vhost-user 支持设计

> 状态：**V0–V5 已实现并推送**（2026-12）。提交：V0 `f813e77`、V1 `43b5615`、V2 `8a32b34`、
> V3 `e2efff2`、收尾 `829b47e`、V4 `163d603`+`7aec576`、V5 `4f9e8c4`+`2ebba2f`。
> 目标：把 ehyp 从“内置设备模型 + 少量 vhost-user 实验代码”升级为
> “传输/控制面在内、数据面可插拔”的架构，支持外部 vhost-user 后端（net / vsock / blk / fs），
> 并保持现有内置设备路径零回归。
>
> 已实现范围：GET_QUEUE_NUM/feature 交集/HVA vring 地址/memfd 强制；per-VM VmMemoryMap 多 region；
> REPLY_ACK、GET/SET_VRING_BASE、SET_VRING_ERR、RESET_OWNER、GET_STATUS、GET/SET_CONFIG；
> 后台读线程 + 后端 CONFIG_CHANGE/VRING_ERR/IOTLB 消息；断线重连与队列重放；ioeventfd 反注册；
> 快照 quiesce/resume；daemon `vhost_user_status`；直接 KVM_IRQFD（MSI-X 路由 + 专用 GSI）零
> vmexit 路径；vhost-user-blk / vhost-user-fs 前端与配置；virtio-iommu MAP/UNMAP/DETACH 的
> IOTLB 事件转发；vhost-user-fs DAX `SHMEM_MAP`/`SHMEM_UNMAP` 真正映射/撤销 DAX 窗口。
> 实测：q35+OVMF Linux virtio_net 绑定 + 协议全流程（Python 桩），2 vCPU 默认路径回归正常；
> 直接 irqfd（V4）日志确认 `direct irqfd registered dev=<slot> q=0 gsi=64`，无性能回退；
> 单测 365 项全过。
> **V4/V5 实测数据说明（2026-12-24）**：现有证据是功能/回归级 + V5 virtiofs 数据面 benchmark——
> V4：日志 `direct irqfd registered dev=<slot> q=0 gsi=64`，q35+OVMF 2 vCPU 默认路径回归通过；
> V5：单测 + Python 桩（协议/快照/DAX 映射/设备状态），真实 `virtiofsd 1.13.2` 端到端（microvm +
> memfd + virtiofs.ko，`VFS-E2E mounted`/`READ_OK`/`WRITE_OK`，宿主出现 `from-guest.txt`）。
> **V5 数据面 benchmark（2026-12-24，pod `kvmdev-async`，virtiofsd 1.13.2 真实后端）**：
> microvm + vhost-user-fs + memfd，自编静态 musl `vfsbench`（5 次重复，每次 64 MiB 顺序 I/O +
> 1000 次元数据操作）：
> - 写：402 / 704 / 730 / 676 / 644 MB/s（中位 **~676 MB/s**）
> - 读：1435 / 1552 / 1565 / 1207 / 1564 MB/s（中位 **~1552 MB/s**）
> - create+write+unlink：平均 **~401 µs/次**
> **仍未做**：同机 vhost-user vs in-process（virtio-9p）的吞吐 A/B 对比（宿主无
> `vhost-device-net`/SPDK，net/blk 只能测协议层）；q35 2 vCPU 下 V4 直接 irqfd vs 非直接 irqfd
> 的延迟 A/B。后续若补齐对比，把数字补到这里。

---

## 1. 目标与非目标

**目标**

1. 同一个 virtio 设备（guest 可见面不变）可以在三种数据面之间切换：
   - `in-process`：现有内置模型（virtio-net slirp/TAP、virtio-vsock、virtio-blk io_uring worker …）
   - `vhost-user`：外部进程，经 Unix socket + SCM_RIGHTS 传 eventfd/memfd
   - `kernel-vhost`（可选，后续）：`/dev/vhost-net`、`/dev/vhost-vsock`，无设备时自动回退
2. 支持多队列（MQ）、MSI-X 与 INTx 两种中断路径、`REPLY_ACK`、`GET/SET_CONFIG`、
   `GET/SET_VRING_BASE`、`SET_VRING_ERR`、后端主动消息（配置变更、IOTLB、vring err）。
3. 内存表支持多 region、每 region 带 memfd + offset；内存映射按 VM 隔离，不再用进程全局变量。
4. 与快照 v3 兼容：vhost-user 设备可被保存/恢复（有明确的一致性语义）。
5. 后端崩溃/断开可检测、可重连；配置非法（非 memfd、缺 socket）在启动前报错。

**非目标（第一版）**

- 不做 live migration / 脏页日志（`SET_LOG_BASE` 等）。
- 不做 vhost-user 后端的 IOMMU 翻译（virtio-iommu + vhost-user 组合先拒绝；后续按 IOTLB 协议补）。
- 不要求后端支持 `VHOST_USER_PROTOCOL_F_DEVICE_STATE`；不支持时按“排空 + 重连”语义恢复。

---

## 2. 现状盘点

已有：

- `crates/easy-hypervisor-vmm/src/vhost_user.rs`：12 字节头 + SCM_RIGHTS 的 `recv_msg/send_msg`，
  `VhostUserClient` 同步请求/应答，支持 `GET/SET_FEATURES`、`SET_OWNER`、`SET_MEM_TABLE`、
  `SET_VRING_NUM/ADDR/BASE/KICK/CALL/ENABLE`、`GET_PROTOCOL_FEATURES`、`GET_QUEUE_NUM`、`SET_STATUS`。
- `crates/easy-hypervisor-vmm/src/virtio_vhost_user.rs`：`VhostUserNet`、`VhostUserVsock` 实现
  `VirtioDevice`，复用 `VirtioPci<D>`；kick eventfd 走 KVM ioeventfd，call eventfd 由 reactor 观察后
  `kick_bsp()`，`poll()` 再 `raise_queue()` 注入 MSI-X/INTx。
- `virtio_core.rs`：`VirtioPci<D>` 的 `ioevent_specs()` / `completion_watch_fds()` / `queue_ready()` 钩子。
- `devices.rs::register_vhost_ioevents` 在 BAR 被写入后注册 ioeventfd；`machine_run.rs` 的 reactor
  监听 call eventfd。
- 配置：`[network] backend = "vhost-user"` + `socket`（强制 `[memory] backend = "memfd"`），
  `[virtio.vsock] backend = "vhost-user"`。

必须修的缺口（按严重度）：

| # | 位置 | 问题 |
|---|---|---|
| 1 | `vhost_user.rs:285` | `GET_QUEUE_NUM` 把 `reply.payload.len()`（恒为 8）当队列数；协议返回的是 `u64` 队列上限。 |
| 2 | `virtio_vhost_user.rs:197` | `SET_VRING_ADDR` 直接发 `Ring.desc/avail/used`（**guest 物理地址**）；vhost-user 要求 **user_addr**（前端宿主虚拟地址），需按内存表做 GPA→HVA 翻译。 |
| 3 | `virtio_vhost_user.rs:152` + `lib.rs:758-777` | 内存信息放在进程全局 `OnceLock`（`GUEST_MEMFD`/`GUEST_RAM_REGION`），多 VM 互相覆盖；只发一个 region；memfd 缺失时静默发 `fd=None`。 |
| 4 | `vhost_user.rs:273-287` | `SET_FEATURES` 发的是后端 features 而不是协商交集；无 `REPLY_ACK` 校验；无 `RESET_OWNER`/`GET_STATUS`；`SET_VRING_BASE` 永远 0；无 `SET_VRING_ERR`；无 `GET_VRING_BASE`。 |
| 5 | `vhost_user.rs` | 无后端主动消息接收路径（`VHOST_USER_BACKEND_CONFIG_CHANGE_MSG` 等）；控制 socket 只在同步请求时读。 |
| 6 | `virtio_core.rs:350` | `SetDeviceStatus` 只在 0 时 reset 本地，从不把 `SET_STATUS`/`RESET_OWNER` 通知后端；reset 时直接 `client=None` 丢 socket。 |
| 7 | `machine_create/build.rs:244` | microvm 的 net 路径完全不看 `backend="vhost-user"`，静默走内置 slirp；`VirtioPci` 也没有实现 `snapshot_state/restore_state`，vhost 设备快照丢状态。 |
| 8 | `devices.rs:262` | ioeventfd 只注册不反注册（BAR 重编程/设备 reset/热拔后旧映射仍在）。 |

---

## 3. 目标架构

```
            guest
              │  MMIO / PCI config / notify
              ▼
   ┌─────────────────────┐
   │ Transport           │  VirtioPci<D> / VirtioMmio<D>
   │  - common cfg       │  特性协商、queue 寄存器、MSI-X/INTx、ISR
   │  - config space     │  ioeventfd / irqfd 注册信息
   └─────────┬───────────┘
             │ VirtioDevice (控制面)
   ┌─────────▼───────────┐
   │ Device front-end    │  设备语义：features/config、queue 生命周期、reset
   │  VhostUserNet       │  ── 只做“配置/协商/转发事件”，不碰 guest 内存
   │  VhostUserVsock     │
   │  VirtioNetMmio ...  │
   └─────────┬───────────┘
             │ QueueBackend (数据面)
   ┌─────────▼───────────┐
   │ InProcess │ VhostUser │ KernelVhost
   │ 本地模型  │ 外部进程   │ /dev/vhost-*
   └─────────────────────┘
```

### 3.1 数据面抽象

在 `virtio_core.rs` 引入 `QueueBackend`（或让 `VirtioDevice` 继续作为唯一 trait，但把数据面钩子
收敛成一组明确方法；第一版不强制大重构，按下面接口演进）：

```rust
pub enum QueueReady {
    /// 已由前端本地完成
    Local,
    /// 交给外部数据面（vhost-user / kernel vhost）
    Offloaded,
}

pub trait VirtioDevice: Send {
    // ...现有 features/config/queues/notify/reset...
    fn backend_kind(&self) -> BackendKind { BackendKind::InProcess }
    fn queue_ready(&mut self, q: usize) {}
    fn notify(&mut self, q: usize, mem: &DmaView) -> bool; // 前端本地完成才返回 true
    fn kick_fds(&self) -> Vec<(u32, RawFd)> { vec![] }
    fn call_watch_fds(&self) -> Vec<CallWatch> { vec![] }
    fn on_device_status(&mut self, status: u8) {} // DRIVER_OK / reset 通知后端
    fn snapshot_state(&self) -> Option<Vec<u8>> { None }
    fn restore_state(&mut self, b: &[u8]) -> bool { false }
}
```

`VirtioPci<D>` 只负责：

- 把 `device_status` 变化（含 0 复位、DRIVER_OK）传给 `inner.on_device_status`；
- 把 `queue_ready` 传给 `inner.queue_ready`；
- 把 `ioevent_specs()` / `completion_watch_fds()` 暴露给 `Devices`；
- 自己实现 `PciDeviceInfo::snapshot_state/restore_state`（transport 状态 + `inner` 状态），这样
  vhost-user 设备和内置设备都能进快照 v3。

### 3.2 通用 vhost-user 前端

把现有 `VhostUserNet`/`VhostUserVsock` 里重复的 `front` 逻辑收敛为：

```rust
pub struct VhostUserFront {
    cfg: VhostUserCfg,                 // socket 路径、队列数、features、协议特性、后端类型
    mem: Arc<VmMemoryMap>,             // per-VM 内存表（见 3.3）
    client: Option<Arc<VhostUserConn>>,// 控制面连接（请求/应答 + 后端消息任务）
    kicks: Vec<EventFd>,               // 每队列 kick eventfd（KVM ioeventfd 目标）
    calls: Vec<CallFd>,                // 每队列 call eventfd（reactor / irqfd 目标）
    pending: Arc<AtomicU64>,           // call 完成位图（reactor 写、poll 读）
    state: FrontState,                 // 状态机，见 5
    qstate: Vec<QueueState>,           // 每队列：num/ready/desc/avail/used/base/enabled
    features: u64,                     // 协商后的 guest 可见 features
}
```

设备类型只需实现 `VhostUserDevice`（`device_id`、`config_bytes`、`config_write`、
`get_config/set_config` 的编解码、可选的 feature 过滤）：

```rust
pub trait VhostUserDevice: Send {
    fn device_id(&self) -> u32;
    fn features_word(&self, sel: u32) -> u32;
    fn config_bytes(&self, out: &mut Vec<u8>);
    fn config_write(&mut self, off: u64, data: &[u8]) {}
    fn queue_count(&self) -> usize;
    fn kind(&self) -> &'static str; // "virtio-net" / "virtio-vsock"
}
```

`VhostUserNet` / `VhostUserVsock` 变成薄壳：`VhostUserFront` + 设备配置。

---

## 4. 内存表与地址翻译（必须先做）

### 4.1 per-VM 内存描述，替换全局 `OnceLock`

新增（`lib.rs` 或新文件 `guest_mem.rs`）：

```rust
#[derive(Clone)]
pub struct RamRegion {
    pub gpa: u64,          // guest 物理基址
    pub len: u64,
    pub host: u64,         // 宿主虚拟地址（前端 mmap 基址）
    pub fd: Option<RawFd>, // memfd / hugetlbfs 文件的 dup（anonymous 为 None）
    pub fd_offset: u64,    // 文件内偏移
}

pub struct VmMemoryMap {
    regions: Vec<RamRegion>, // 按 GPA 排序
}
impl VmMemoryMap {
    pub fn from_guest_memory(mem: &GuestMemoryMmap) -> Result<Self, VmmError>;
    pub fn gpa_to_hva(&self, gpa: u64, len: u64) -> Option<u64>;
    pub fn hva_to_gpa(&self, hva: u64) -> Option<u64>;
    pub fn vhost_mem_regions(&self) -> Vec<MemRegion>; // SET_MEM_TABLE 用
}
```

- `allocate_guest_memory()` 返回 `(GuestMemoryMmap, VmMemoryMap)`（或把 `VmMemoryMap` 存到
  `MicroVm` 并在构造 `VirtioPci` 之前传给前端）。
- 删除 `GUEST_MEMFD` / `GUEST_RAM_REGION` 全局，改为 `Arc<VmMemoryMap>` 注入 `HostCtx` / 前端。
- 内存后端要求：vhost-user 必须能拿到 fd。`memfd` 和 `hugetlbfs` 可以；`anonymous` 在配置校验
  阶段直接拒绝（现有校验已要求 memfd，扩展说明 hugetlbfs 也可）。`guest_memfd_dup()` 为 `None`
  时 `ensure_backend()` 必须返回错误而不是发空 fd。
- 多 region：至少发送 slot 0（主 RAM）和所有 RAM 区域（若未来支持 >3 GiB 的高位内存、virtio-mem
  热插 region）；pflash/ROM/ECAM 不是 DMA 目标，不进表（若后端需要可只给 RAM）。每 region 单独
  一个 fd，遵守 SCM_RIGHTS 每消息 ≤ 253 个 fd（QEMU 用 `VHOST_USER_ADD_MEM_REG` 扩展，第一版 region
  数很少，一次发完即可）。

### 4.2 GPA→HVA

vhost-user 的 `SET_VRING_ADDR` 用 **user_addr**，而 `Ring` 里存的是 guest 物理地址：

```rust
fn set_vring_addr(&mut self, q: usize) -> io::Result<()> {
    let qs = &self.qstate[q];
    let desc  = self.mem.gpa_to_hva(qs.desc,  num * 16)?;
    let avail = self.mem.gpa_to_hva(qs.avail, 4 + 2 * num)?;
    let used  = self.mem.gpa_to_hva(qs.used,  4 + 8 * num)?;
    // 注意：描述符里的 addr 是 guest 物理地址，后端按 SET_MEM_TABLE 的 gpa→host 自行翻译；
    // 只有 vring 本身三个指针需要 HVA。
    self.conn.set_vring_addr(&VringAddr { index: q as u32, desc_user_addr: desc, avail_user_addr: avail, used_user_addr: used, ..Default::default() })
}
```

`log_guest_addr` 第一版为 0（不做迁移日志）。跨 region 的 ring 应拒绝（返回错误、记日志）。

### 4.3 IOMMU

vhost-user 数据面绕过 `VirtioPci::dma_view`，virtio-iommu 的翻译不会生效。因此：

- 配置校验：`[network] backend="vhost-user"` 或 `[virtio.vsock] backend="vhost-user"` 与
  `[virtio.iommu] devices` 同时命中该设备时直接报错；
- 后续支持 `VHOST_USER_PROTOCOL_F_IOMMU_PLATFORM` + IOTLB 消息时再放开（单独里程碑）。

---

## 5. 协议层改造（`vhost_user.rs`）

### 5.1 消息矩阵

| 消息 | 方向 | 现状 | 目标 |
|---|---|---|---|
| `GET_FEATURES` / `SET_FEATURES` | F→B | 有；SET 发后端全集（错） | SET 发 `backend & guest_offered` 交集 |
| `SET_OWNER` / `RESET_OWNER` | F→B | 只有 SET | reset 时发 RESET_OWNER（或 `RESET_DEVICE`，若协议支持） |
| `SET_MEM_TABLE` | F→B | 有，单 region，fd 可空 | 多 region，fd 必填，`REPLY_ACK` 校验 |
| `SET_VRING_NUM` | F→B | `num.max(2)` | 精确 num（1..=max） |
| `SET_VRING_ADDR` | F→B | 发 GPA（错） | 发 HVA（见 4.2） |
| `SET_VRING_BASE` | F→B | 恒 0 | 用前端 ring 的 `next_avail`（恢复/重连时） |
| `GET_VRING_BASE` | F→B | 无 | 快照/停机时取回后端 last_avail |
| `SET_VRING_KICK/CALL` | F→B | 有 | 有；带 `REPLY_ACK` |
| `SET_VRING_ERR` | F→B | 无 | 提供 err eventfd，记录后端报错 |
| `SET_VRING_ENABLE` | F→B | 有 | 有；快照前 `false`、恢复后 `true` |
| `GET_QUEUE_NUM` | F→B | 解析错（`payload.len()`） | 读 u64，作为后端支持的最大队列数 |
| `GET/SET_CONFIG` | F→B | 无 | 支持 `PROTOCOL_F_CONFIG` 时同步设备配置（MAC、status、max_pairs…） |
| `GET_STATUS` / `SET_STATUS` | F→B | 只有 SET_STATUS | 状态机驱动：DRIVER_OK 时发，reset 发 0 |
| `VHOST_USER_BACKEND_CONFIG_CHANGE_MSG` | B→F | 无 | 触发配置中断 + `GET_CONFIG` 刷新前端 config bytes |
| `VHOST_USER_BACKEND_IOTLB_MSG` | B→F | 无 | 第一版不协商 `IOMMU_PLATFORM`，收到即报错 |
| `VHOST_USER_BACKEND_VRING_ERR_MSG` | B→F | 无 | 记日志/置链路错误标志 |

### 5.2 请求/应答与 `REPLY_ACK`

- 协商 `PROTOCOL_F_REPLY_ACK` 后，对 `SET_MEM_TABLE`、`SET_VRING_ADDR`、`SET_VRING_KICK/CALL`、
  `SET_VRING_ENABLE`、`SET_CONFIG` 等带 `NEED_REPLY_MASK` 发送；读回 `REPLY_MASK` 消息，
  payload 为 4 字节 errno（0=成功），非 0 返回错误。若后端未协商 `REPLY_ACK`，不发该标志。
- `VhostUserConn` 需要支持**并发**：一个后台读任务持续读 socket，区分应答（`REPLY_MASK`）与后端
  主动消息（非应答）；请求用 `oneshot` 等待对应应答（可按消息顺序配对；若需要并发请求，加
  request id 或串行化控制面——vhost-user 本身按序应答，串行化一个控制面互斥锁即可）。
- 发送 fd：保持 `send_msg` 的“发送后关闭传入 fd”语义，但调用方传 `dup` 的 fd；接收端对
  `SET_VRING_KICK/CALL` 返回的 fd 用 `OwnedFd` 管理，避免泄漏。

### 5.3 后端主动消息

在 `VhostUserConn` 里用 tokio `UnixStream` 的 `AsyncFd`/`readable` 任务：

- `BACKEND_CONFIG_CHANGE_MSG`：设置 `config_dirty` 原子标志 + `kick_bsp()`；前端 `poll()` 里
  `GET_CONFIG` 更新本地 config，再 `raise_config()`。
- `BACKEND_VRING_ERR_MSG`：记录 `err_count` / 日志，必要时置 `VIRTIO_NET_S_LINK_DOWN`。
- 读任务遇到 EOF/错误：置 `disconnected`，通知 reactor，触发重连状态机（见 6.3）。

---

## 6. 前端生命周期与数据流

### 6.1 状态机

```
Disconnected ──connect/negotiate──▶ Negotiated
     ▲                                   │ SET_MEM_TABLE
     │                                   ▼
     │                               MemoryReady
     │                                   │ 首个 queue_ready / DRIVER_OK
     │                                   ▼
     │                               Running ◀── SET_VRING_ENABLE(true)
     │                                   │ pause/快照/reset
     │                                   ▼
     └──────────── reset/断开 ────── Quiescing（SET_VRING_ENABLE(false)）
```

- 连接时机：**首次 `queue_ready` 或 `DRIVER_OK`** 时懒连接（保留现有行为，避免固件/探测阶段就
  连后端），也可配置 `preconnect = true` 在 VM 启动时连接以便快速失败。
- `reset`（device_status=0）：`SET_VRING_ENABLE(false)` → `RESET_OWNER` → `SET_STATUS(0)` →
  关闭连接、清 `programmed`，但**保留** kick/call eventfd（KVM ioeventfd 注册不失效，下次重连
  直接复用）。
- `DRIVER_OK`：`SET_STATUS(status)`；若协商了 CONFIG，发 `SET_CONFIG` 写 MAC/status。

### 6.2 kick / call 两条路径

- **kick**：`VhostUserFront::kick_fds()` 给 `Devices::register_vhost_ioevents()` 注册 KVM
  ioeventfd，datamatch = 队列号，len = notify 写宽度（modern PCI 2 字节）。后端队列编程完成后
  才允许 kick 生效；在 ioeventfd 未注册（BAR 未分配）时 `notify()` 兜底写 kick eventfd。
  BAR 重新编程、设备 reset、热拔时调用 `unregister_vhost_ioevents()`（`KVM_IOEVENTFD_FLAG_DEASSIGN`）。
- **call → 中断**：
  - 第一版（保持现有）：reactor 监听 call eventfd → `pending |= 1<<q` → `kick_bsp()` →
    运行循环 `poll()` → `raise_queue(q)` → `pending_msi`/INTx。对所有 MSI-X/INTx 通用，无需
    KVM GSI 路由。
  - 第二版（零 vmexit 优化）：队列使用 MSI-X 且表项已编程时，前端为每个队列创建独立 eventfd，
    `KVM_SET_GSI_ROUTING` 加 MSI 路由（addr/data 取 MSI-X 表项），`KVM_IRQFD` 绑定一个专用 GSI，
    把该 eventfd 作为 `SET_VRING_CALL` 给后端；guest 改 MSI-X 表时更新路由。INTx 路径直接
    `KVM_IRQFD` 绑到设备 GSI。第一版先把接口留出来（`CallMode::Reactor | CallMode::Irqfd`）。

### 6.3 后端崩溃/重连

- 读任务发现 EOF：`FrontState::Disconnected`，保持 vCPU 运行（guest 看到链路错误/无完成），
  reactor 不重复 kick。
- 重连：指数退避（100ms → 1s → 5s，上限 5s），重新 `negotiate → SET_MEM_TABLE → 对每个已
  ready 的队列重发 SET_VRING_NUM/ADDR/BASE/KICK/CALL/ENABLE`；`SET_VRING_BASE` 用前端
  `next_avail`，避免重放旧请求。
- 重连成功发 `SET_STATUS`；失败继续退避，不影响 VM 其他设备。
- 配置项：`reconnect = true`（默认）、`reconnect_max_delay_ms = 5000`。

---

## 7. 设备接入与配置

### 7.1 配置形态

```toml
[memory]
backend = "memfd"          # vhost-user 必需（hugetlbfs 也支持）

[network]
device = "virtio-net"
backend = "vhost-user"
socket = "/run/vhost-user-net.sock"
queue_pairs = 4            # 协商 MQ；后端 GET_QUEUE_NUM 必须 >= 2*pairs+1
mac = "52:54:00:12:34:56"
preconnect = false

[virtio.vsock]
enabled = true
backend = "vhost-user"
socket = "/run/vhost-user-vsock.sock"
cid = 3

# 后续：
# [virtio.fs] backend = "vhost-user" socket = "..."
# [storage] backend = "vhost-user" socket = "..."  (vhost-user-blk)
```

- `easy-hypervisor-config`：`Network` / `VirtioVsockConfig` 已有 `backend/socket`，补 `preconnect`、
  `reconnect`；校验：
  - `backend="vhost-user"` ⇒ `memory.backend ∈ {memfd, hugetlbfs}`、`socket` 非空、设备类型受支持；
  - 与 virtio-iommu 冲突时报错；
  - `queue_pairs > 1` 时要求后端支持 `PROTOCOL_F_MQ`（运行时协商失败则降级到 1 对并告警）。
- **microvm 路径补齐**：`machine_create/build.rs` 的 net 分支判断 `ncfg.backend == "vhost-user"`，
  构造 `VirtioPci::new(VhostUserNet::new(...), gsi)` 并放进 `pci` 或 `VirtioMmio`（microvm 默认无 PCI
  时用 mmio 变体；vhost-user kick 的 mmio ioeventfd 已有 `machine_run.rs` 的注册逻辑）。
- q35/i440fx 的 `machine_pc.rs` 两处 net 构造统一抽到 helper，避免两处分支漂移。
- 启动前检查：`socket` 存在且可连接（`preconnect` 时）、后端 `GET_FEATURES` 覆盖必需特性
  （`VIRTIO_F_VERSION_1`、`VHOST_USER_F_PROTOCOL_FEATURES`），不满足直接失败并给出清晰错误。

### 7.2 daemon / API

- `/api/command` 增加只读查询（可选）：`{"command":"vhost_user_status"}` 返回每个 vhost 设备的
  socket、状态、协商 features、队列 enabled 状态、重连次数，便于 smoke 断言。
- 日志：连接、协商 features、每队列编程、断开/重连、后端 err 消息都打 `tracing::info/warn`。

---

## 8. 快照/恢复语义

快照 v3（`snapshot.rs`）已支持多 vCPU + irqchip/PIT + 设备状态。对 vhost-user 设备：

**保存（VM 已暂停、AP 已 park）**

1. `SET_VRING_ENABLE(false)` 所有队列（停止后端取新请求），等待短超时让在途请求完成（可配置
   `quiesce_timeout_ms`，默认 50ms）。
2. 对每队列 `GET_VRING_BASE` 取后端 `last_avail_idx`（用于校验/诊断）；前端保存：
   - `VirtioPci` transport 状态（features、status、queue 寄存器、MSI-X 表/vector、config 等）；
   - `VhostUserFront` 状态：每队列 `num/ready/desc/avail/used`（**GPA**）、`next_avail/next_used`、
     `enabled`、协商 features/协议特性、设备 config bytes；
   - 若后端支持 `PROTOCOL_F_DEVICE_STATE`：`GET_DEVICE_STATE` 原始字节一并保存。
3. 若后端不支持 `DEVICE_STATE`：快照语义为“队列边界”，在途包/连接丢失（文档明确）；保存后
   可保持连接（`SET_VRING_ENABLE(true)` 恢复运行）或按需重连。

**恢复**

1. 新建前端（配置相同 socket），按保存的 features 重新 `negotiate`（校验后端 features 兼容）、
   `SET_MEM_TABLE`（用新 RAM 映射的 memfd/host 地址）。
2. 若保存了 `DEVICE_STATE`：`SET_DEVICE_STATE`；否则 `SET_CONFIG`（若协商）+ 每队列
   `SET_VRING_NUM/ADDR`（GPA→新 HVA）/`SET_VRING_BASE(next_avail)`/`KICK`/`CALL`/`ENABLE`。
3. 写回 `VirtioPci` 状态并恢复 MSI-X 表；guest RAM 与 vCPU 状态按 v3 恢复。
4. 失败处理：恢复时后端不可连/特性不兼容 → 整个 restore 返回错误（`snapshot::load` 失败，
   daemon 报错），不留下半恢复状态。

**注意**：vhost-user 设备的 `VirtioPci<D>::snapshot_state` 必须返回 `Some(...)`，否则
`Devices::snapshot_state` 会写入 `has=0`，恢复后设备寄存器全丢。实现时把 `VhostUserFront`
的 `qstate` 和 `VirtioPci` transport 一起序列化。

---

## 9. 测试矩阵

1. **协议 golden**（`vhost_user.rs` 单测）
   - 头部/标志/fd 传递；`REPLY_ACK` 成功与 errno 失败；`GET_QUEUE_NUM` 解析 u64；
   - 多 region `SET_MEM_TABLE`（2 个 fd）；`SET_FEATURES` 交集；`GET/SET_CONFIG`；
   - `GET_VRING_BASE`/`SET_VRING_BASE`；`RESET_OWNER` 顺序；后端主动 `CONFIG_CHANGE`。
2. **同进程测试后端**（扩展现有 `spawn_backend`）
   - 校验 `SET_VRING_ADDR` 收到的是 HVA（等于 `mem.host + gpa`），不是 GPA；
   - 校验 kick eventfd 被 guest notify 触发、call eventfd 触发中断；
   - 多队列（2 对 + ctrl）；后端断开后自动重连并重放队列；
   - 无 memfd 配置启动失败；后端缺 `VERSION_1` 启动失败。
3. **真实后端**（pod/CI 有 `vhost-device-net` 或 `qemu` 时可跑）
   - Linux guest q35 与 microvm：DHCP 获取地址、ping 网关、iperf 吞吐对比 in-process；
   - DragonFly/illumos 若镜像具备 virtio-net 驱动，至少 probe/链路 up。
   - **已实测（2026-12-23，pod `kvmdev-async`）virtiofsd 1.13.2 真实后端 e2e**：
     - 宿主：Ubuntu `virtiofsd`（`/usr/libexec/virtiofsd`，需 `--sandbox none`）、`linux-image-generic`
       7.0.0-56（`virtiofs` 是模块，`/boot/vmlinuz-7.0.0-56-generic` 自带 `virtio_pci/mmio/blk/net`）、
       `busybox-static` + `cpio` + `zstd` 构造带 `virtiofs.ko` 的 initrd。
     - 启动：`/usr/libexec/virtiofsd --shared-dir /tmp/vfs-share --socket-path /tmp/vfs.sock --sandbox none`
     - 配置：microvm + `[memory] backend="memfd"` + `[virtio.fs] enabled=true tag="hostfs"
       backend="vhost-user" socket="/tmp/vfs.sock"`；guest init 内 `insmod /virtiofs.ko`、
       `mount -t virtiofs hostfs /mnt/share`，读 `hello.txt` 并写 `from-guest.txt`。
     - 结果：guest 串口 `VFS-E2E mounted` / `READ_OK: hello-from-host` / `WRITE_OK` / `DONE`，
       宿主共享目录出现 `from-guest.txt`（内容 `written-by-guest`），virtiofsd 正常断开退出。
     - 过程中修复的前端问题：`SET_STATUS` payload 改 8 字节 u64；`SET_STATUS`/`RESET_DEVICE` 按
       协商的 `PROTOCOL_F_STATUS`/`PROTOCOL_F_RESET_DEVICE` 条件发送、不再发 `RESET_OWNER`；
       virtio-mmio `SHM_LEN` 返回 `0xffffffff`（无 DAX 区，避免 guest `-EBUSY`）；reactor 监视
       virtio-mmio vhost-user 的 call eventfd 唤醒 HLT 的 vCPU。
   - **最小 vhost-user-net 帧转发后端（2026-12-24）**：`scripts/vhost-user-net-demo.py` 实现完整握手 +
     split ring 数据面，TX 帧写入主机 TAP（`--tap <ifname>`）或内置 10.0.2.2 ARP/ICMP 网关，
     RX 帧写回 guest。pod `kvmdev-async`（microvm + `[network] backend="vhost-user"` + memfd +
     静态 busybox initrd）实测：内置网关 `ping 10.0.2.2` 2/2；`--tap vun-tap0` guest
     `ping 10.0.3.1` 2/2，确认双向以太网帧转发。
4. **回归**
   - 现有全部 smoke（23/23）不变：默认仍是 `in-process`；
   - 多 VM 同进程（若 daemon 支持）各自 memfd/region 不串。
5. **快照**
   - vhost-user net 设备 VM 快照→恢复→guest 继续收发包；
   - 后端不支持 `DEVICE_STATE` 时的降级语义。
6. **fuzz**：`recv_msg` 截断/超大 payload/异常 fd 数量不 panic、不泄漏 fd。

---

## 10. 分阶段实施与工作量

| 阶段 | 内容 | 估算 | 验收 |
|---|---|---|---|
| V0 | 修 4 个正确性 bug：`GET_QUEUE_NUM`、`SET_VRING_ADDR` GPA→HVA、`SET_FEATURES` 交集、memfd 缺失报错；`VirtioPci` 补 `snapshot_state/restore_state` | 1–2 天 | 单测更新；现有 vhost-user 单测全过 |
| V1 | `VmMemoryMap` 替换全局 `OnceLock`；多 region `SET_MEM_TABLE`；`REPLY_ACK`；`GET/SET_VRING_BASE`；`SET_VRING_ERR`；`RESET_OWNER`；状态机（connect/program/reset） | 3–4 天 | 同进程后端测试覆盖；无全局状态 |
| V2 | 后端主动消息（tokio 读任务）+ `GET/SET_CONFIG` + config change 中断；后端断开重连；microvm net 接入；ioeventfd 反注册 | 3–4 天 | 重连测试；q35+microvm 实机 DHCP |
| V3 | 快照/恢复完整支持（quiesce、保存/恢复前端状态、`DEVICE_STATE` 可选）；daemon 状态查询 | 2–3 天 | 快照恢复后发包 |
| V4 | 直接 irqfd（MSI-X GSI 路由 + INTx irqfd）零 vmexit 优化 | **已完成**（功能验证；无吞吐 A/B 数据，见顶部说明） | 日志确认注册成功；默认路径回归正常 |
| V5 | 泛化到 vhost-user-blk / vhost-user-fs；virtio-iommu IOTLB | **已完成**（真实 `virtiofsd` e2e + 单测/Python 桩；vfsbench 实测读写与元数据延迟见顶部说明） | 单测 + Python 桩 + virtiofsd e2e |

总计核心（V0–V3）约 10–13 个工作日；V4/V5 独立评估。

---

## 11. 风险与兼容性

- **HVA 要求后端 MAP_FIXED 到相同地址**：vhost-user 标准行为；测试后端需模拟；若后端不支持同址
  映射，只能退回 `SET_MEM_TABLE` 约定（协议本身要求同址）。
- **MSI-X 表重编程与 GSI 路由**（V4）：路由更新与 vCPU 并发需在暂停/锁内完成。
- **快照恢复跨进程地址变化**：快照保存的是 GPA，恢复时重新翻译 HVA；`Ring` 字段不能提前翻译。
- **多 VM**：`devices.rs` 的 `vhost_ioeventfds` 已是 per-VM，但内存信息与 `guest_ram_region` 是
  全局，必须一起收敛到 `VmMemoryMap`。
- **现有行为保持**：默认 `backend = "in-process"`，不触碰内置 slirp/TAP/vsock 路径；全量 smoke
  作为回归门禁。
