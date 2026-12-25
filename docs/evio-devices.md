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

## 与 easy-vm-virtio core 的对应

- core 新增 `evio_channel.rs` / `evio_channel_dev.rs`（帧编解码 + 队列驱动 + C ABI）与
  `evio_shmem.rs` / `evio_shmem_dev.rs`（窗口映射 + 通知队列 + C ABI）。
- EVRP 通过 `evio_channel_rpc.rs` 跑在 evio-channel 上；`serial_rpc.rs` 保留给
  virtio-serial 控制台/fallback。
- core 删除 `p9.rs`/`p9_dev.rs`、`scsi.rs`/`scsi_dev.rs`；`vsock.rs`/`vsock_dev.rs` 被
  evio-channel 取代（不再提供 OS socket 集成）。
