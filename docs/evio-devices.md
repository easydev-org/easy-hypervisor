# evio 私有 virtio 设备（evio-channel / evio-shmem）

状态：设计 + 初版实现（分支 `feat/evio`）。

## 目标

为 easy-vm-virtio 的 portable 驱动体系提供两个**私有** virtio 设备，由 easy-hypervisor
原生实现（不依赖 QEMU 上游设备，也不复用 virtio-vsock 语义）：

- **evio-channel**（device type `0x2A` = 42，PCI `1af4:106a`）：私有连接式字节通道，替代
  vsock 的 host↔guest 通信角色。只服务我们自己的 `evcore`/EVRP，不接入任何 OS socket 框架。
- **evio-shmem**（device type `0x2B` = 43，PCI `1af4:106b`）：私有共享内存数据面，host 与
  guest 映射同一段物理内存，用于大块数据零拷贝（文件、视频/音频帧）。

两者都只走 modern virtio-pci（`VirtioPci<D>`，BAR0 common/notify/isr/device-cfg，BAR1 MSI-X）
和 virtio-mmio（microvm）；不支持 legacy。

## evio-channel

### 队列

- queue 0：guest → host（请求 / 数据 / 控制）
- queue 1：host → guest（响应 / 数据 / 控制）

每个描述符链对应一个完整的 evio 帧，可跨越多个描述符（按顺序拼接）。

### 帧格式（little-endian）

```text
+--------+---------+------+------+---------+-------+------+-------+--------+
| magic  | version | op   | rsvd | channel | flags | len  | seq   | credit |
| u32    | u16     | u16  | u16  | u32     | u32   | u32  | u32   | u32    |
+--------+---------+------+------+---------+-------+------+-------+--------+
| payload (len bytes)                                                       |
+---------------------------------------------------------------------------+
```

固定头 32 字节：

| 字段 | 偏移 | 说明 |
|---|---|---|
| magic | 0 | `0x4556494F`（"EVIO"） |
| version | 4 | 1 |
| op | 6 | 操作码（见下） |
| rsvd | 8 | 0 |
| channel | 10 | 通道号（guest 选择，等价于 port） |
| flags | 14 | bit0 `MORE`（分片，预留）；其余必须为 0 |
| len | 18 | payload 字节数（不含头） |
| seq | 22 | 每通道递增序号 |
| credit | 26 | 本端当前可用接收窗口（字节） |

操作码：

| op | 名称 | 方向 | payload |
|---|---|---|---|
| 1 | `CONNECT` | guest→host | 空；host 按 channel 连接到配置的 host target |
| 2 | `CONNECT_ACK` | host→guest | `u32 status`（0 = ok） |
| 3 | `DATA` | 双向 | 流式字节 |
| 4 | `CREDIT_UPDATE` | 双向 | 空；`credit` 字段有效 |
| 5 | `SHUTDOWN` | 双向 | 空（半关闭） |
| 6 | `RESET` | 双向 | 空（强制关闭） |
| 7 | `PING` | 双向 | opaque bytes |
| 8 | `PONG` | 双向 | 回显 |

### 流控

- 每个方向维护 `credit`（接收窗口，默认 256 KiB）。发送方不得让在途字节超过对端最新
  `credit`；接收方消费数据后按批量（≥ 64 KiB）发 `CREDIT_UPDATE`。
- host 侧连接：`CONNECT` 时连接到 `[virtio.evio-channel] listen`（`tcp:<ip:port>` 或
  `unix:<path>`），成功回 `CONNECT_ACK(status=0)`，失败回 `CONNECT_ACK(status=errno)` 并关闭
  该 channel。host 侧为每个 channel 起一个读线程，把 host 数据读入队列并在下一次 `poll`
  时以 `DATA` 帧发给 guest。

### 配置空间（32 字节）

| 偏移 | 大小 | 字段 |
|---|---|---|
| 0 | u32 | version = 1 |
| 4 | u32 | max_channels（16） |
| 8 | u32 | max_frame（65536） |
| 12 | u32 | features（bit0 = credit 流控，bit1 = 支持 shmem 句柄，当前 0x3） |
| 16 | u32 | rx_queue_size（256） |
| 20 | u32 | tx_queue_size（256） |
| 24 | u32 | reserved |
| 28 | u32 | reserved |

### Host 侧实现

`crates/easy-hypervisor-vmm/src/virtio_evio_channel.rs`：实现 `VirtioDevice`，`device_id() = 42`，
`supports_packed = true`，`needs_host_poll = true`。行为类似 `virtio_vsock.rs`，但帧格式、
操作码、错误语义完全独立。

### 配置

```toml
[virtio.evio-channel]
enabled = true
transport = "auto"        # auto | pci | mmio
slot = 12                 # 可选
# `evrp:` = ehyp 内嵌的 EVRP 桥（替代 easyvm-agent：HTTP `agent` 命令和 `ehyp agent` CLI 都走
# 这条通道上的 EVRP）；`unix:<path>` / `tcp:<ip:port>` 仍连接外部宿主目标。
listen = "evrp:"
```

### 宿主侧 EVRP（替代 easyvm-agent）

`crates/easy-hypervisor-vmm/src/evio_evrp.rs`：`listen = "evrp:"` 时在 VM 进程内启动一个
loopback/unix 监听器作为 `ForwardTarget`；guest 在 evio-channel 上 `CONNECT` 后，宿主在该
字节流上作为 EVRP 客户端发请求（PING / INFO / FS_* / EXEC / JOB / KILL / SHUTDOWN /
SET_DISPLAY），响应由 guest evcore 的 RPC 线程通过 `virtio_rpc_poll_evio()` 回送。

- HTTP `POST /api/command {"command":"agent","text":"/healthz|/info|/exec|/shutdown|/set_display|/list|/get|/put|/rm", ...}`
  全部映射到 EVRP；`/exec` 在宿主机侧轮询 `JOB` 直到退出，超时则 `KILL`。
- 旧的 TCP 反向 agent（`easyvm-agent -connect`、protobuf v2、`agent-protocol` feature /
  `agent_reverse.rs` / `guest_agent.rs` / `--agent-listen`）已删除；`--agent-listen` /
  `--agent-token` / `--agent-sock` 仅作为弃用的 no-op 接受。
- 隔离 leader 模式下 `agent` 请求由 leader 经 `supervise.sock` / `run.sock` 转发到持有
  evio-channel 设备的 VM 子进程执行。
- 非 EVRP 的字节（evio-channel 自检字符串）由桥原样回显，因此 guest `EVIO_CHANNEL_TEST`
  仍能通过。

## evio-shmem

### 形态

- host 分配一段页对齐的共享内存（匿名 `mmap(MAP_SHARED|MAP_ANONYMOUS)`，或
  `[virtio.evio-shmem] path` 指定的文件），注册为 KVM memory slot（slot 32），
  并把 guest-physical 基址和大小写进设备配置空间。
- guest 驱动按配置空间的 `base/size` 映射这段物理内存；host 直接读写同一批页，零拷贝。
- 数据布局由上层协议（例如 EVRP 媒体帧、文件块）定义；设备本身只提供内存窗口和通知队列。

### 配置空间（32 字节）

| 偏移 | 大小 | 字段 |
|---|---|---|
| 0 | u64 | base（guest-physical 起始地址） |
| 8 | u64 | size（字节） |
| 16 | u32 | version = 1 |
| 20 | u32 | features（bit0 = 可写，bit1 = 通知队列） |
| 24 | u32 | notify_queue_size（256） |
| 28 | u32 | reserved |

### 通知队列

- queue 0（可选）：guest 提交 `struct evio_shmem_msg { u32 op; u32 flags; u64 offset; u64 len; }`
  （24 字节）作为 doorbell/控制消息；host 在 `notify()` 时排空并记录。op：
  - 1 = `NOTIFY`：guest 写完共享内存，通知 host 消费；
  - 2 = `ACK`：guest 确认已消费 host 数据；
  - 3 = `SYNC`：请求 host 对文件后端做 msync（文件模式）。
- host 需要唤醒 guest 时，通过 MSI-X 中断（config change 或 queue 0 完成）通知，具体由
  guest 驱动轮询/中断处理。

### Host 侧实现

`crates/easy-hypervisor-vmm/src/virtio_evio_shmem.rs`：实现 `VirtioDevice`，`device_id() = 43`，
1 个队列，配置空间给出 base/size；`virtio_extra::build_evio_shmem_pci()` 负责 mmap 和注册
memory slot（类似 `build_pmem_pci`，但窗口在 PCI ECAM 下方，slot 32）。

### 配置

```toml
[virtio.evio-shmem]
enabled = true
transport = "auto"
slot = 13
size_mib = 16
# path = "/tmp/evio-shmem.img"   # 可选；省略则匿名共享内存
```


### 上层窗口协议（evio-shmem v1，协议冻结 2026-12-27）

共享窗口（`base/size` 来自设备配置空间）的布局、描述符环和 credit 协议固定如下。所有多字节
字段为 little-endian；host 侧实现于 `easy-hypervisor-vmm/src/virtio_evio_shmem.rs`
（`WindowHeader` / `WindowDesc`），guest 侧实现于 `virtio-core/src/evio_shmem.rs` 与
`easy-vm-virtio/shims/common/evio_shmem_abi.h`（`struct evio_shm_hdr` / `struct evio_shm_desc`）。

#### 窗口布局

```text
offset 0                    WindowHeader (128 B)
g2h_ring_off (128)          guest -> host descriptor ring (ring_entries * 64 B)
h2g_ring_off (128 + n*64)   host -> guest descriptor ring (ring_entries * 64 B)
data_off (64-byte aligned)  data area (data_len = window_size - data_off)
```

- 规范布局：`ring_entries` 默认 256，`max_chunk` 默认 `min(data_len, 1 MiB)`，`data_off =
  align64(128 + 2 * ring_entries * 64)`。窗口至少需要 `128 + 2*ring_entries*64` 字节。
- 快照/多 VM：窗口始终是独立的 KVM memory slot（slot 32）或文件后端（`[virtio.evio-shmem]
  path`）；快照只保存窗口内的协议头与环状态，窗口内容由宿主后端重建，不塞进 1 GiB 的
  snapshot blob 限制。文件后端在 `SYNC` doorbell 时做 `msync`。
- 数据区字节由描述符的 `off`（相对 `data_off`）和 `len` 指定；所有数据均为零拷贝映射，
  host 与 guest 读写同一批页。

#### WindowHeader（128 B）

| 偏移 | 大小 | 字段 | 说明 |
|---|---|---|---|
| 0 | u32 | magic | `0x314D5345`（"ESM1"） |
| 4 | u32 | version | 1 |
| 8 | u32 | flags | bit0 `HOST_READY`、bit1 `GUEST_READY`、bit2 `FILE_BACKED` |
| 12 | u32 | hdr_size | 128 |
| 16 | u64 | window_size | 整个窗口字节数（必须等于设备配置空间的 size） |
| 24 | u64 | data_off | 数据区起点（相对窗口基址） |
| 32 | u64 | data_len | 数据区长度 |
| 40 | u64 | g2h_ring_off | guest→host 环起点 |
| 48 | u64 | h2g_ring_off | host→guest 环起点 |
| 56 | u32 | ring_entries | 每个环的描述符槽数 |
| 60 | u32 | desc_size | 64 |
| 64 | u32 | g2h_head | guest 写计数（单调递增） |
| 68 | u32 | g2h_tail | host 读计数 |
| 72 | u32 | h2g_head | host 写计数 |
| 76 | u32 | h2g_tail | guest 读计数 |
| 80 | u32 | g2h_credit | guest→host 方向剩余 credit（字节） |
| 84 | u32 | h2g_credit | host→guest 方向剩余 credit（字节） |
| 88 | u32 | max_chunk | 单个描述符最大负载 |
| 92 | u32 | generation | 窗口重建/恢复时递增 |
| 96 | 32 | reserved | 必须为 0 |

#### WindowDesc（64 B）

| 偏移 | 大小 | 字段 | 说明 |
|---|---|---|---|
| 0 | u64 | off | 相对 `data_off` 的负载偏移 |
| 8 | u32 | len | 负载长度（1..=max_chunk） |
| 12 | u32 | flags | bit0 `HOST_OWNED`、bit1 `DONE`、bit2 `READONLY`、bit3 `ZEROCOPY` |
| 16 | u32 | seq | 方向内单调序号 |
| 20 | u32 | kind | 0 CONTROL、1 FILE、2 GPU_FB、3 EVRP、4 NET |
| 24 | i32 | status | `0` 或负 errno（`-22` EINVAL、`-38` ENOSYS、`-5` EIO、`-12` ENOMEM、`-16` EBUSY、`-28` ENOSPC、`-2` ENOENT） |
| 28 | u32 | pad0 | 0 |
| 32 | 32 | reserved | 0 |

#### 环与 credit 语义

- 生产者把描述符写入 `ring[idx % ring_entries]`，然后递增 `head`（release）；消费者读取
  `tail` 到 `head` 之间的条目并递增 `tail`。保留一个空槽语义：`head - tail >= ring_entries`
  表示环满，`head == tail` 表示空。计数器为回绕 u32，差值按无符号计算。
- `HOST_OWNED` 表示 host 负责消费该描述符；host 消费后置 `DONE` 并写 `status`。
  `READONLY` 表示 host 不得修改该负载（guest→host 输入）。`ZEROCOPY` 提示负载可长期驻留。
- 每个方向在途字节数不得超过 `credit`；消费方释放空间后以 `u32` 增量更新 `credit`（在窗口
  头部原子写入，或通过 doorbell `ACK` 通知）。`max_chunk` 限制单描述符长度，便于 host 分批。
- Doorbell 队列（evio-shmem queue 0）的 24 B `ShmemMsg`（op=NOTIFY/ACK/SYNC, offset, len）
  只负责通知；数据与描述符都在窗口内，doorbell 不携带负载。
- 错误处理：描述符越界返回 `ENOSPC`，长度非法返回 `EINVAL`，未知 kind/版本返回 `ENOSYS`；
  出错时生产者不得推进 `tail`，由上层在 `status` 中记录并回滚 credit。

#### 版本协商

`WindowHeader.version` 与设备配置空间 `version` 必须都为 1；不匹配时接收方拒绝并返回
`E_NOSYS`，不得解析窗口其余部分。`generation` 在窗口重建、快照恢复或 host 重新初始化时
递增，guest 看到 generation 变化后必须重置本地 head/tail 缓存并从头部重新读取。

## 与 easy-vm-virtio core 的对应

- core 新增 `evio_channel.rs` / `evio_channel_dev.rs`（帧编解码 + 队列驱动 + C ABI）与
  `evio_shmem.rs` / `evio_shmem_dev.rs`（窗口映射 + 通知队列 + C ABI）。
- EVRP 通过 `evio_channel_rpc.rs` 跑在 evio-channel 上；`serial_rpc.rs` 保留给
  virtio-serial 控制台/fallback。
- core 删除 `p9.rs`/`p9_dev.rs`、`scsi.rs`/`scsi_dev.rs`；`vsock.rs`/`vsock_dev.rs` 被
  evio-channel 取代（不再提供 OS socket 集成）。

## evio 控制通道（协议冻结 v1，2026-12-26）

所有设备的控制/事件统一走 evio-channel 的独立控制流（channel 0..9），仅当 guest 协商
`EVIO_MANAGED` 时启用。编码实现：guest 侧 `easy-vm-virtio/crates/virtio-core/src/evio_ctrl.rs`
（host 侧对应 `easy-hypervisor-vmm/src/evio_ctrl.rs`）。

### channel 分配

| channel | 用途 |
|---|---|
| 0 | 主机控制（HELLO/CAPS、SNAPSHOT、STATS） |
| 1 | EVRP 字节流（现有 `evio_channel_rpc`） |
| 2 | blk（卷增删） |
| 3 | net（端口增删、链路状态） |
| 4 | serial（控制台端口） |
| 5 | rng |
| 6 | balloon |
| 7 | gpu（DISPLAY_SET/ACK） |
| 8 | input |
| 9 | snd |

### 帧格式（little-endian）

```text
magic u32 ("ECP1" = 0x31504345) | version u8 (=1) | op u8 | rsvd u16 | channel u32 | payload...
```

帧头 12 字节，payload 长度由 opcode 固定决定。

### 操作码与 payload

| op | 名称 | 方向 | payload（字节） |
|---|---|---|---|
| 1 | `HELLO` | g→h | `u32 version, u32 caps` |
| 2 | `CAPS` | h→g | `u32 caps, u32 instance` |
| 3 | `DISPLAY_SET` | h→g | `u32 width, u32 height` |
| 4 | `DISPLAY_ACK` | g→h | `i32 status, u32 width, u32 height` |
| 5 | `VOLUME_ADD` | h→g | `u32 volume, u64 sectors, u8 read_only, u8[3] pad` |
| 6 | `VOLUME_REMOVE` | h→g | `u32 volume` |
| 7 | `VOLUME_ACK` | g→h | `u32 volume, i32 status` |
| 8 | `PORT_ADD` | h→g | `u32 port, u8 mac[6], u8[2] pad` |
| 9 | `PORT_REMOVE` | h→g | `u32 port` |
| 10 | `PORT_ACK` | g→h | `u32 port, i32 status` |
| 11 | `SNAPSHOT_PREPARE` | h→g | 空 |
| 12 | `SNAPSHOT_ACK` | g→h | `i32 status` |
| 13 | `SNAPSHOT_RESUME` | h→g | 空 |
| 14 | `RESUME_ACK` | g→h | `i32 status` |
| 15 | `STATS_REQ` | h→g | 空 |
| 16 | `STATS_REPLY` | g→h | `u64 rx_bytes, u64 tx_bytes, u64 requests` |
| 17 | `LINK_STATE` | h→g | `u32 port, u32 up` |
| 18 | `ERROR` | g→h | `i32 code` |

### 能力位（HELLO/CAPS `caps`）

| bit | 名称 | 含义 |
|---|---|---|
| 0 | `DISPLAY` | 支持 DISPLAY_SET/ACK（GPU 绑定后生效） |
| 1 | `VOLUME_HOTPLUG` | 支持卷增删 |
| 2 | `PORT_HOTPLUG` | 支持网卡端口增删 |
| 3 | `SNAPSHOT` | 支持 SNAPSHOT_PREPARE/RESUME 握手 |
| 4 | `STATS` | 支持 STATS_REQ/REPLY |
| 5 | `SHMEM` | 支持下层 evio-shmem 数据面 |
| 6 | `HOST_EVENTS` | 支持主机事件推送（LINK_STATE 等） |

### 语义约定

1. 协商顺序：guest 打开 channel 0 发送 `HELLO`（上报自身能力），host 回 `CAPS`（交集能力 +
   实例号）；之后 host 才可发控制请求。未收到 `HELLO` 前 host 不得假设 guest 支持扩展。
2. `DISPLAY_SET` 在 guest 侧必须走 OS 正规显示路径（Windows DMM `CommitVidPn`、macOS
   `setDisplayMode`/IOFramebuffer、Linux DRM modeset）；设备侧不允许用热插拔脉冲伪装。
3. `VOLUME_ADD/REMOVE`、`PORT_ADD/REMOVE` 对应稳定控制器上的动态子实体：驱动受控地调用 OS
   块设备/网卡注册与注销 API，不触发 PCI 热插拔；id 在设备生命周期内单调不复用。
4. `SNAPSHOT_PREPARE` 要求 guest 停止接收新请求、flush 数据面并把在途 I/O 清零后回 ACK；
   `SNAPSHOT_RESUME` 要求 guest 重新装载队列状态并恢复服务后回 ACK。ACK 超时（默认 5s）
   则快照失败、不产生不一致镜像。
5. 未知 opcode / 版本必须回 `ERROR(-38)`（ENOSYS）且不破坏已建立状态。

## evio-shmem 上层窗口协议（规格 v1 草案）

> 已由上文「evio-shmem v1（协议冻结 2026-12-27）」取代；此处保留历史草案链接以便追溯。
> 实现与冻结版本一致：`WindowHeader` 128 B + 双向 `WindowDesc` 环（64 B）+ 数据区 + credit。
