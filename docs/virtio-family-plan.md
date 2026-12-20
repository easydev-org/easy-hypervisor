# virtio 家族补齐方案（1–9）— 设计文档（待审核）

> 目标：在现有封闭 CPU/设备模型与 `EHYP-IPC/1` 架构下，补齐 virtio 家族中实际有需求的设备：
>
> 1. virtio-rng (id 4)
> 2. virtio-serial + virtio-console (id 3)
> 3. virtio-vsock (id 19)
> 4. virtio-9p (id 9)
> 5. virtio-scsi (id 8)
> 6. virtio-fs (id 26)
> 7. virtio-iommu (id 23)
> 8. virtio-pmem (id 27) / virtio-mem (id 24)
> 9. vhost-net / vhost-vsock / vhost-user 加速路径
>
> 约束（继承既有原则）：
> - 设备可见面必须是**封闭、显式声明**的模型：只通告本实现真正服务的 feature 位，不把宿主能力透传给 guest。
> - 只用 PCI（q35/i440fx）与 microvm 的 virtio-mmio（modern v2）两条 modern transport，不再新增 legacy 0.9.5 形态。
> - 不做 TCG；不做多架构。
> - 新增行为一律走 `MachineConfig` 字段，不新增行为型环境变量（`envcfg` 回归测试继续生效）。
> - 每次提交都必须：单测 + golden + `tests/device_fuzz.rs` 覆盖 + pod `kvmdev-async` 实测 + 全量 smoke 保持 18/21。

---

## 0. 现状与公共底座改造

### 0.1 现状

| 层 | 现状文件 | 说明 |
|---|---|---|
| 共享队列 | `virtio_ring.rs` | `Ring`（desc/avail/used、indirect desc、`drain`/`drain_limited`/`collect_avail`、`add_used`） |
| MMIO transport | `virtio_mmio.rs` | `Transport` + `DevInfo` + `read`/`write`/`WriteOutcome`，统一 20 个寄存器解码 |
| MMIO 设备 trait | `virtio_dev.rs` | `MmioVirtio`（read/write/irq_state/poll/notify_queues/notify_queue/pump_rx/…）+ `resolve` 按 base 查表 |
| PCI 公共解码 | `virtio_pci_common.rs` | `CommonCfg`/`read_common`/`write_common`/`QueueSnap`/`MsixEntry`/`msix_bar_*`/`build_caps`/`msi_for` |
| PCI 设备 | `virtio_pci_blk.rs`、`virtio_pci_blk_legacy.rs`、`virtio_pci_net.rs`、`virtio_pci_gpu.rs` | **各自重复实现 BAR 布局、能力链、MSI-X 向量、队列读写、notify 分发**（每个 350–800 行） |
| 设备注册 | `lib.rs`（`VIRTIO_*_ADDR`/GSI）、`machine_create/build.rs`（`mmio_devs`）、`machine_pc.rs`（`br.add`）、`q35_plan.rs`（槽位 + `_PRT`）、`device_support.rs` | 每加一个设备要改 5–6 处 |
| 异步/唤醒 | `machine_run.rs`（virtio-net ioeventfd + reactor、virtio-blk io_uring worker、PIT timer、timer kick）、`virtio_blk_worker.rs`、`virtio_dev.rs::notify_queues/notify_queue` | 新设备复用同一套 ioeventfd/reactor 机制 |

### 0.2 第一步：`VirtioDevice` 抽象 + 通用 PCI transport（必须最先做）

新增 `crates/easy-hypervisor-vmm/src/virtio_core.rs`（名字暂定）：

```rust
/// Transport-independent device behaviour. One impl per device model.
pub trait VirtioDevice: Send {
    fn device_id(&self) -> u32;
    fn features_word(&self, sel: u32) -> u32;         // word0/word1(VERSION_1)
    fn config_bytes(&self, out: &mut Vec<u8>);
    fn num_queues(&self) -> usize;
    fn queues(&self) -> &[Ring];
    fn queues_mut(&mut self) -> &mut [Ring];
    fn notify(&mut self, qidx: usize, mem: &GuestMemoryMmap); // drain queue qidx
    fn reset(&mut self);                                      // status=0
    fn irq_state(&mut self) -> (bool, bool) { (false, false) }
}
```

- `VirtioMmio<D: VirtioDevice>`：薄封装，内部 `Transport` + `D`，实现 `MmioVirtio`；`read/write` 直接调 `virtio_mmio::read/write`，`Notify(q)` 调 `D::notify`。现有 `VirtioNetMmio`/`VirtioBlkMmio`/`VirtioGpuMmio`/`VirtioInput`/`VirtioBalloonMmio` 逐步改为 `VirtioMmio<Core>`（分两步：先新设备用，再迁移旧设备，避免一次大改破坏 21 OS 回归）。
- `VirtioPci<D: VirtioDevice>`：唯一一份 PCI modern transport 实现：
  - BAR0 = modern 窗口（COMMON 0x0000 / NOTIFY 0x1000 / ISR 0x2000 / DEVICE_CFG 0x3000，`0x4000` 字节）；
  - BAR1 = MSI-X table+PBA（`0x2000` 字节）；
  - 能力链 `virtio_pci_common::build_caps(modern_bar=0, msix_bar=1, msix_entries=1+num_queues, ...)`；
  - `num_queues = 1 + D::num_queues()`（vector 0 = config，vector 1.. = 队列）；
  - `common_cfg` 读写全部走 `read_common`/`write_common`/`apply_queue_addr`；
  - 通知：`Window::Notify(o)` → `qidx = o/2` → `D::notify(qidx)`；
  - 中断：MSI-X 由 `msi_for` 生成 `pending_msi`；无 MSI-X 或未使能时按 `IrqPolicy.allow_intx` 走 INTx 电平（`gsi`/`interrupt_pin`/`legacy_irq` 语义与现有 `virtio_pci_net.rs` 相同）；
  - `PciDeviceInfo`：`vendor_id=0x1af4`，`device_id=0x1040+type`（modern-only，rev 1），`subsystem_id=device_id`，`class` 由设备提供；
  - `reset()` 调 `D::reset()`。
  - 迁移顺序：先用 `VirtioPci<D>` 实现新设备（rng/serial/vsock/…），再把 `virtio_pci_gpu.rs`、`virtio_pci_net.rs`、`virtio_pci_blk.rs` 改为 `VirtioPci<Core>` 的薄壳（保留 `blk_legacy` 的 transitional 特例：其 BAR0 legacy I/O + BAR1 modern + BAR2 MSI-X 继续独立存在，不并入 `VirtioPci`）。

### 0.3 通用设备配置与注册

`MachineConfig` 增加通用表（`deny_unknown_fields`，`validate()` 校验）：

```toml
[[virtio]]
device = "rng"            # rng | serial | vsock | 9p | scsi | fs | iommu | pmem | mem
transport = "pci"         # pci (default on q35/i440fx) | mmio (microvm/firecracker)
slot = 9                  # PCI only, optional; default auto from a fixed pool
```

- 每个设备自己的专属参数仍放在对应设备节里（例如 `[virtio.rng]`、`[virtio.serial]`、`[virtio.vsock]`、`[virtio.ninep]`、`[virtio.fs]`、`[virtio.pmem]`、`[virtio.mem]`），避免 `[[virtio]]` 里塞 union；或统一 `[virtio.<name>]` 表 + `enabled = true`。**待审核选择**：我建议 `[virtio]` 顶层表，每个设备一个子表：
  ```toml
  [virtio.rng]
  enabled = true
  [virtio.serial]
  enabled = true
  ports = ["console", "agent"]
  [virtio.vsock]
  enabled = true
  cid = 3
  listen = "unix:/run/ehyp/vsock/<vm>.sock"
  ```
  这样与现有 `[network]`/`[display]`/`[input]` 风格一致，也便于每个设备独立 `validate()`。
- `transport` 默认值：`q35`/`i440fx` → `pci`；`microvm`/`firecracker` → `mmio`。显式 `transport = "mmio"` 时仅 microvm 允许（q35 没有 virtio-mmio 窗口）；`pci` 在 microvm 且 `pci=true` 时允许（Cloud Hypervisor 形态）。
- PCI 槽位：在 `q35_plan.rs` 增加 `SLOT_VIRTIO_EXTRA_START = 9`（9..=18 共 10 个槽位，避开已用的 0..8 与 xHCI 7/SPARE 7/8；与现有冲突时 `DevicePlan::place` 报错），GSI 分配 `PCI_VIRTIO_GSI_BASE = 21`（21..=23 + 现有 11/15/16/17/18/19/20；不足时复用 MSI-X，INTx 只在 `[irq] allow_intx_fallback = true` 时生成 `_PRT` 行）。
- MMIO 槽位：`lib.rs` 的固定槽位 0..6 已用（blk/net/gpu/input×2/balloon/hotplug），新设备从 **slot 7** 开始（`VIRTIO_MMIO_BASE + 7*0x200`，GSI `virtio_irq_base + 7`），按配置顺序分配；`build_virtio_devices` 返回的 `VdevBundle` 增加 `extra: Vec<(u64, Box<dyn MmioVirtio>)>`，在 `machine_create.rs` 的 `virtio` 注册表里追加，`mmio_devs` 追加 ACPI 描述符；`virtio_irq_base + i` 需 < 48（ioapic2 支持 24 条 = GSI 24..47，最多 17 个额外 mmio 设备）。
- 每个设备一个 cargo feature（`dev-virtio-rng`、`dev-virtio-serial`、`dev-virtio-vsock`、`dev-virtio-9p`、`dev-virtio-scsi`、`dev-virtio-fs`、`dev-virtio-iommu`、`dev-virtio-pmem`、`dev-virtio-mem`），加入 `full`；`device_support.rs::compiled()`/`compiled_features()` 同步；缺失时 `device_support::missing()` 报错。
- 中断/异步接线：`machine_run.rs` 的 reactor 目前对 net 做 `notify_queues()` 注册 ioeventfd。通用化：对注册表中每个设备遍历 `notify_queues()`，为 `(base + 0x50, qidx)` 注册 KVM ioeventfd（datamatch=qidx, len=4），每队列一个 tokio reactor 调 `notify_queue(qidx, mem)` + `drive_irq_lines`；需要 host→guest 推送的设备（serial/vsock/9p/fs）实现 `wake_fd()`/`pump_rx()`，由 reactor 在 eventfd 就绪时唤醒 BSP。

### 0.4 通用测试要求

- 每个设备：golden 测试（feature word0/1 精确位集、config 空间布局、PCI id/class/subsystem/caps、MMIO 寄存器身份）；`tests/device_fuzz.rs` 加一个随机 MMIO 压测；`virtio_pci_common` 的 common-cfg 测试复用。
- 每个设备：`kvmdev-async` 的 7.0 microvm（kernel/split 两种 irqchip）或 q35 Linux guest 实测（内核自带驱动），并在 `easy-hypervisor-vm` 新增 1–2 个 smoke 清单（`os/linux-<dev>.toml`，使用 `text`/`serial` 断言）。
- 回归门禁：全量 smoke 保持 18/21（illumos/solaris 上游问题不变）。

---

## 1. virtio-rng（id 4）

- **协议**：1 个 virtqueue（0）。请求头 `virtio_rng_req { u32 type; }`（无 payload），设备把 `u32` 长度（0 = 耗尽）写入请求头，再填满 chain 中所有可写 buffer。config 空间为空（`VIRTIO_RNG_F` 无 feature 位）。
- **实现**：`virtio_rng.rs`；`VirtioRngCore`：`read` 用 `getrandom(2)` 或 `/dev/urandom` fd（`libc::getrandom` 每次直接填 guest buffer 的 host 切片，避免中间拷贝；失败返回 0 长度）。
- **配置**：`[virtio.rng] enabled = true`；`transport` 自动；PCI 槽位自动；class `(0x00, 0xff, 0x00)`（misc/other）。
- **测试**：golden（feature word0=0、word1=1、config 空、PCI id `0x1044`、class）；fuzz；Linux `hw_random/virtio-rng` 读 `/dev/hwrng` 校验随机性；microvm + q35 各一次。
- **工作量**：约 150 行 + 测试 80 行。

## 2. virtio-serial + virtio-console（id 3）

- **协议**：队列 0 = control（`virtio_console_control`：device-ready、port-ready、port-open、port-name、port-add/remove）；队列 1..N = 每个端口一对 rx/tx（或单 tx/rx 对：virtio-serial 端口有 `in_vq` + `out_vq`，按端口号成对）。设备 id 3。
- **功能位（封闭）**：`VIRTIO_CONSOLE_F_MULTIPORT`（bit 1，当端口数 > 0 且需要命名端口时）、`VIRTIO_CONSOLE_F_SIZE`（可选，console 端口上报行列）、`VIRTIO_F_VERSION_1`。不通告 `EMERG_WRITE`/`CONSOLE_F_EMERG_WRITE` 之外未实现项。
- **实现**：`virtio_serial.rs`；端口类型：
  - `console`：guest 的 `/dev/hvc0`，host 侧写 `serial_log` 或独立日志文件，host 侧输入来自现有 `serial_in`/`stdin`（复用 `uart8250` 的共享 sink 与 RX 队列，或独立 `Arc<Mutex<VecDeque<u8>>>`）；
  - `agent`：host 侧为 unix socket（`unix:<path>`，默认 `<work_dir>/serial-agent-<id>.sock`），双向字节流；用现有 `ipc`/reactor 的 eventfd 唤醒 guest；
  - `name` 在 control 队列里通过 `PORT_NAME` 设置；`PORT_READY` 后 guest 才能打开。
- **配置**：
  ```toml
  [virtio.serial]
  enabled = true
  ports = ["console", "agent"]        # 或 [[virtio.serial.port]] name=... backend=...
  ```
  端口数上限 8（队列数 ≤ 17，MSI-X 向量 1+1+2N ≤ 18）。
- **测试**：golden（feature word0 = MULTIPORT|SIZE 位、word1=1；control 队列握手；端口 config 布局 `struct virtio_console_config { cols,rows,max_nr_ports,emerg_wr }`）；fuzz；Linux `virtio_console` 绑定 `/dev/hvc0` 并 echo；q35/microvm。
- **工作量**：约 350 行 + 测试。

## 3. virtio-vsock（id 19）

- **协议**：队列 0 = rx、1 = tx、2 = event。包头 `virtio_vsock_hdr`（src_cid, dst_cid, src_port, dst_port, len, type, op, flags, buf_alloc, fwd_cnt，44 字节小端）。类型：STREAM（1）；op：REQUEST/RESPONSE/RST/SHUTDOWN/RW/CREDIT_UPDATE/CREDIT_REQUEST/PING。
- **功能位（封闭）**：只通告 `VIRTIO_F_VERSION_1`；不支持 SEQPACKET/DGRAM、不支持多传输。
- **实现**：`virtio_vsock.rs`；guest CID 默认 3（配置可改），host CID 2；`[virtio.vsock] listen = "unix:<path>"`（或 `tcp:<addr:port>`，复用 `ForwardTarget` 解析）：guest 发起 `REQUEST(port)` 时 host 连到该目标，建立一对 `(src_port, dst_port)` 流，RX/TX 队列按 credit 窗口（`buf_alloc`/`fwd_cnt`）分片发送；host 侧 reader 线程把字节排入 rx 队列并 `notify_wake()`。事件队列发送 `TRANSPORT_RESET`/`CONNECT` 事件（最小集）。
- **配置**：
  ```toml
  [virtio.vsock]
  enabled = true
  cid = 3
  listen = "unix:/run/ehyp/vsock.sock"   # 或 tcp:127.0.0.1:47590
  ```
- **测试**：golden（包头布局、feature word、PCI id `0x1053`）；fuzz；Linux `vmw_vsock_virtio_transport` + `socat VSOCK-CONNECT:2:<port>` 或自定义小工具连通 unix socket；microvm + q35。
- **工作量**：约 700 行 + 测试。

## 4. virtio-9p（id 9）

- **协议**：队列 0 = request、1 = response（virtio-9p 默认 2 队列，tag 在 config 空间 `char tag[20]`）。9P2000.L 消息：`Tversion/Rversion`、`Tattach/Rattach`、`Twalk/Rwalk`、`Tlopen/Rlopen`、`Tlcreate/Rlcreate`、`Tread/Rread`、`Twrite/Rwrite`、`Tclunk/Rclunk`、`Tstatfs/Rstatfs`、`Tgetattr/Rgetattr`、`Tsetattr/Rsetattr`、`Treaddir/Rreaddir`、`Tmkdir/Rmkdir`、`Tunlinkat/Runlinkat`、`Trenameat/Rrenameat`、`Tfsync/Rfsync`。
- **功能位（封闭）**：`VIRTIO_9P_MOUNT_TAG`（bit 0）+ `VIRTIO_F_VERSION_1`；不通告 `VIRTIO_F_ANY_LAYOUT` 等。
- **实现**：`virtio_9p.rs`；后端 = 宿主目录（`[virtio.9p] share = "/path"`），路径 confine 在 share 根内（拒绝 `..`、绝对路径、symlink 逃逸，复用 `share.rs` 的 canonicalize 策略）；fid 表（u32→打开路径/句柄），支持只读/读写开关 `readonly`；`Tversion` 协商 msize（上限 64KiB）。每请求同步执行（本地文件 I/O 足够快），响应写回 response 队列；必要时可把大 I/O 交给 blocking pool，但第一版同步即可。
- **配置**：
  ```toml
  [virtio.9p]
  enabled = true
  tag = "hostshare"
  share = "/tmp/share"
  readonly = true
  ```
- **测试**：golden（config tag 布局、feature word、PCI id `0x1009`）；fuzz；Linux `mount -t 9p -o trans=virtio,version=9p2000.L hostshare /mnt` 读写/列目录；microvm + q35。
- **工作量**：约 900–1200 行 + 测试。

## 5. virtio-scsi（id 8）

- **协议**：1 个 control 队列（0）+ N 个 request 队列（默认 1，可配 `queues` 1..4，通告 `VIRTIO_SCSI_F_MQ` 与 `num_queues`）；请求头 `virtio_scsi_req_cmd`（lun[8], id, task_attr, prio, crn, cdb[32], cdb_len）+ 设备可写数据 + response（`virtio_scsi_resp_cmd`：sense_len, residual, status_qualifier, status, response, sense[96]）。control 队列命令：`TMF`、`AN_QUERY`、`AN_NOTIFY`、`SUBSCRIBE`、`EVENT_INFO`（最小实现：ACK 未知命令）。
- **功能位（封闭）**：`VIRTIO_SCSI_F_INOUT`（可选）、`VIRTIO_SCSI_F_HOTPLUG`（可选）、`VIRTIO_SCSI_F_CHANGE`（可选）；第一版只通告 `VIRTIO_F_VERSION_1` + 必要位（`INOUT` 用于双向数据，若不实现则不通告）。
- **SCSI 命令层**（`scsi.rs`，与 virtio-scsi 解耦，方便 AHCI 以后复用）：
  - `TEST UNIT READY (0x00)`、`REQUEST SENSE (0x03)`、`INQUIRY (0x12)`（EVPD=0 标准 36 字节 + VPD 0x00/0x80/0x83）、`READ CAPACITY(10) (0x25)`、`READ CAPACITY(16) (0x9E/0x10)`、`READ(10) (0x28)`、`WRITE(10) (0x2A)`、`READ(16) (0x88)`、`WRITE(16) (0x8A)`、`SYNCHRONIZE CACHE(10) (0x35)`、`MODE SENSE(6/10)`（最小页）、`REPORT LUNS (0xA0)`、`START STOP UNIT (0x1B)`、`GET LUN (0xA2)`、`UNMAP (0x42)`（映射到 `Disk::discard`）；CD-ROM 设备（只读，`INQUIRY` peripheral qualifier/type=5，`READ TOC` 可后续）。
  - LUN 布局：每个 `[[disks]]`/`cdroms` 一个 LUN（LUN 0..N-1），`REPORT LUNS` 返回；`[storage] controller = "scsi"`（新枚举值）或 `[virtio.scsi] disks = [...]`（**待审核**：我建议 `[storage] controller = "virtio-scsi"` 复用现有 `disks`/`cdroms`，与 `ahci`/`nvme` 一致）。
- **配置**：
  ```toml
  [storage]
  controller = "virtio-scsi"
  [virtio.scsi]
  queues = 1          # 1..4
  ```
- **测试**：golden（INQUIRY/READ CAPACITY/REPORT LUNS 字节、feature word、PCI id `0x1008`）；fuzz；Linux `virtio_scsi` 挂载 ext4 根盘（q35）+ microvm 读盘；`disk-fuzz` 里对 SCSI 命令层做随机 CDB 压测（非法 opcode 必须返回 CHECK CONDITION/ILLEGAL REQUEST，不能 panic）。
- **工作量**：约 900–1200 行 + 测试。

## 6. virtio-fs（id 26）

- **协议**：队列 0 = hiprio（高优先级请求）、队列 1..N = request 队列（可配 `queues` 1..4）；config 空间 `struct virtio_fs_config { char tag[36]; u32 num_request_queues; u32 notify_buf_size; }`。请求 = `virtio_fs_in_hdr` + FUSE 请求（`fuse_in_header` + opcode + payload），响应 = `virtio_fs_out_hdr` + `fuse_out_header` + payload。需要 `FUSE_INIT` 协商（`max_write`、`max_readahead`、flags）、`FUSE_LOOKUP`/`GETATTR`/`OPEN`/`READ`/`WRITE`/`READDIR`/`RELEASE`/`FORGET`/`STATFS`/`SETATTR`/`MKDIR`/`UNLINK`/`RENAME`/`FLUSH`/`FSYNC`。
- **功能位（封闭）**：`VIRTIO_F_VERSION_1`；**不通告** `VIRTIO_FS_F_NOTIFY`（无 DAX/notify），不通告 `VIRTIO_FS_F_DAX`；不支持 `FUSE_PASSTHROUGH`/`FUSE_DAX`。
- **实现**：`virtio_fs.rs` + 内部 FUSE 服务器（用户态，基于宿主目录）；与 9p 共享路径 confine 与文件句柄表（可复用 `virtio_9p` 的路径校验/句柄模块）。队列多请求时按 inode/请求 id 并发（同步处理 + 可选 `spawn_blocking` 池，第一版每请求直接处理）。
- **配置**：
  ```toml
  [virtio.fs]
  enabled = true
  tag = "hostfs"
  share = "/tmp/share"
  queues = 2
  readonly = false
  ```
- **测试**：golden（config 布局、feature word、PCI id `0x105A`）；fuzz；Linux 5.10+ `virtiofs` 挂载读写；microvm + q35。
- **工作量**：约 1500–2000 行 + 测试（最大的一块，放在 9p 之后）。
- **风险**：FUSE 协议版本差异（内核 6.x 与 5.x 的 `fuse_init_out` 字段长度），需按内核版本做最小公共字段；无 DAX 时性能受限但功能完整。

## 7. virtio-iommu（id 23）

- **协议**：2 队列：request（0）、event（1）。命令：`ATTACH`、`DETACH`、`MAP`、`UNMAP`、`PROBE`、`RESERVE`（最小集：PROBE 返回 `VIRTIO_IOMMU_P_F_BYPASS`/`DOMAIN_RANGE`/`PROBE_SIZE` 按需）。config：`struct virtio_iommu_config { u64 page_size_mask; u32 input_range_start; u32 input_range_end; u32 domain_range_start; u32 domain_range_end; u32 probe_size; }`。
- **定位**：这不是一个“设备”，而是给 PCI 设备 DMA 做地址翻译的中间层。**没有 VFIO passthrough 时，virtio-iommu 的实际用途有限**（guest 仍能用 identity map）。第一版实现：
  - 完整实现 ATTACH/DETACH/MAP/UNMAP 的地址空间表（`(domain, iova) -> pa`），把 MAP 的页表用于 **virtio 设备 DMA 地址翻译**（需要在每个设备的 `GuestMem` 访问处套一层 `IommuMem` 映射；或仅对 `[virtio.iommu] devices = ["virtio-blk"]` 指定的设备生效）。
  - ACPI 表：`VIOT` 表（描述 virtio-iommu 节点与各 PCI 设备到它的映射）——需要新增 `acpi.rs::build_viot` 并加入 XSDT。
  - 风险：改动面大（所有 DMA 路径），且对当前 OS 回归无收益；建议作为**最后阶段、默认关闭**的 opt-in 功能。
- **配置**：
  ```toml
  [virtio.iommu]
  enabled = false
  devices = ["virtio-blk"]     # 可选；空 = 仅提供设备不翻译
  ```
- **测试**：golden（PROBE/ATTACH/MAP/UNMAP 响应结构、VIOT 表字节）；fuzz；Linux `virtio_iommu` 绑定 + `iommu=on` 下 virtio-blk 仍可读盘（翻译路径）；默认关闭时不改变任何现有 smoke。
- **工作量**：约 1000–1500 行 + 测试（含 VIOT 与 DMA 包装层）。

## 8. virtio-pmem（id 27）/ virtio-mem（id 24）

- **virtio-pmem**：
  - 1 个队列（0），用于 `VIRTIO_PMEM_REQ_TYPE_FLUSH` 请求（`virtio_pmem_req { u32 type }` -> `virtio_pmem_resp { u32 status }`）；config：`struct virtio_pmem_config { u64 start; u64 size; }`（guest 物理地址区间，映射到宿主文件/匿名内存的 DAX 窗口）。
  - ACPI：`NFIT` 表（SPA 范围 + PMEM region）或 `[virtio.pmem] start/size` 由配置给出；guest 用 `nd_pmem`/`dax` 直接访问该物理区间。
  - 实现：在 `machine_create.rs`/`machine_pc.rs` 中把 `start..start+size` 作为 KVM memory slot 映射到宿主文件（`mmap MAP_SHARED`，支持 `flush` 时 `msync`）；`allocate_guest_memory` 旁边新增 `map_pmem_region()`。
  - 配置：`[virtio.pmem] enabled = true; path = "/tmp/pmem.img"; size_mib = 64; start = "0x..."`（start 自动从 MMIO hole 分配，避免与 RAM/ECAM/VGA 冲突）。
  - 测试：golden（config、flush 响应、NFIT 字节）；fuzz；Linux `nd_pmem` 出现 `/dev/pmem0` 并可读写；microvm + q35。
- **virtio-mem**：
  - 队列：0 = request、1 = plug（guest->host，已 plug 的块）、2 = unplug（可选）；config：`struct virtio_mem_config { u64 block_size; u32 node_id; u32 count; u64 region_size; u64 usable_region_size; ... }`（按 virtio-mem 1.2 布局）；feature：`VIRTIO_MEM_F_PLUGGABLE`（按需）、`VIRTIO_F_VERSION_1`。
  - 实现：在现有 `[memory]` 之上新增可插拔区域：`allocate_guest_memory()` 之外为 virtio-mem region 单独 `mmap` 一块 `region_size`（默认匿名/memfd），初始不映射进 KVM slot 或映射为 `MADV_DONTNEED`；host 通过控制 API/配置 `[virtio.mem] size_mib = 512, block_size_mib = 2` 按块 plug/unplug（KVM `set_user_memory_region` 增删子区间 + `madvise`）。
  - 配置：`[virtio.mem] enabled = true; size_mib = 512; block_size_mib = 2`；guest 侧 `virtio_mem` 驱动创建 `/dev/vmem0`，可 `online` 内存块。
  - 测试：golden（config 字段、feature word）；fuzz；Linux `virtio_mem` 驱动识别 region 并 plug 一块（需 guest 配置 `memhp_default_state=online`）；microvm + q35。
- **工作量**：pmem 约 400 行，mem 约 600–800 行（都依赖内存映射/ACPI 扩展，放 9p/scsi/fs 之后）。

## 9. vhost-net / vhost-vsock / vhost-user（加速路径）

- **定位**：数据面加速，不改变设备可见面（guest 看到的仍是 virtio 设备）。当前 ehyp 已有 virtio-net ioeventfd + 每队列 tokio reactor、virtio-blk io_uring worker；vhost 是把队列处理移出 VMM 进程（内核 vhost 或外部 vhost-user 后端）。
- **vhost-user 通用层**（`vhost_user.rs`）：
  - 协议：`VHOST_USER_GET_FEATURES`/`SET_FEATURES`/`SET_OWNER`/`SET_MEM_TABLE`/`SET_VRING_NUM`/`SET_VRING_ADDR`/`SET_VRING_BASE`/`SET_VRING_KICK`/`SET_VRING_CALL`/`SET_VRING_ENABLE`/`GET_PROTOCOL_FEATURES`/`SET_PROTOCOL_FEATURES`/`SET_STATUS`/`GET_QUEUE_NUM`/`SET_VRING_ERR`；通过 `SCM_RIGHTS` 传 eventfd 和 memfd（`sendmsg/recvmsg` 用 `libc`，无新依赖）。
  - 内存表：把 guest RAM 的 KVM slot（host addr/len）以及每个 `memfd` 的 fd 发给后端。
  - 设备侧：`VirtioPci<D>` 的 notify 路径改为写 kick eventfd（或 KVM ioeventfd 直接指向后端 kick fd）；完成中断由后端写 call eventfd → irqfd。
  - 配置：`[network] backend = "vhost-user"` + `socket = "/run/vhost-net.sock"`（或 `[virtio.vsock] backend = "vhost-user"`）；后端进程由外部提供，ehyp 只做前端。
- **vhost-net（内核）**：需要 `/dev/vhost-net`（pod 当前无此设备，CI runner 可能也没有），因此第一版做 **vhost-user**，内核 vhost 作为可选 feature（`dev-vhost-net`），检测 `/dev/vhost-net` 不可用时回退到用户态 reactor，不改变 guest 可见面。需要 `VHOST_SET_OWNER/SET_MEM_TABLE/SET_VRING_*` ioctl 与 TAP fd 传入（`/dev/net/tun`）。
- **vhost-vsock（内核）**：`/dev/vhost-vsock` 同理，作为可选加速，需要 `VHOST_VSOCK_SET_GUEST_CID` 等 ioctl；无设备时回退到 `virtio_vsock.rs` 用户态实现。
- **测试**：vhost-user 协议 golden（消息编解码、fd 传递）；用简单测试后端（同进程线程模拟）验证 kick/call 环回；Linux guest 在 vhost-user net 下 DHCP/ARP 正常；无 `/dev/vhost-*` 时自动回退且现有 smoke 不变。
- **工作量**：vhost-user 约 800–1000 行 + 测试；内核 vhost 约 300 行（可选）。

---

## 10. 里程碑与提交拆分（建议顺序）

| 阶段 | 内容 | 提交数（估） | 验收 |
|---|---|---|---|
| M0 | `VirtioDevice` + `VirtioMmio<D>` + `VirtioPci<D>` + `[virtio.*]` 配置解析/校验 + 通用注册（q35 槽位池 + microvm 槽位 7+）+ reactor 通用 ioeventfd | 3–4 | 现有 21 OS smoke 不变（18/21）；现有设备单测全过 |
| M1 | virtio-rng（MMIO + PCI 各一） | 2 | 单测/golden/fuzz + Linux `/dev/hwrng` |
| M2 | virtio-serial + virtio-console | 2–3 | `/dev/hvc0` echo；agent unix socket |
| M3 | virtio-vsock | 3 | guest `AF_VSOCK` 连 host unix socket |
| M4 | virtio-9p | 3 | Linux 9p2000.L 挂载读写 |
| M5 | virtio-scsi（+ `storage.controller = "virtio-scsi"`） | 4 | Linux virtio_scsi 挂载根盘/CD |
| M6 | virtio-fs | 4 | Linux virtiofs 挂载读写 |
| M7 | virtio-pmem、virtio-mem | 2 + 3 | `/dev/pmem0`、`/dev/vmem0` online |
| M8 | virtio-iommu（默认关闭） | 4 | VIOT + MAP/UNMAP 翻译测试；默认 smoke 不变 |
| M9 | vhost-user 通用层 + vhost-net/vsock 前端 | 4 | 测试后端环回；无 vhost 设备回退 |

每阶段都包含：实现提交、golden/fuzz 测试提交、文档（`docs/configuration.md` + 本文件状态更新）提交；每阶段结束跑一次 `ci`、`kvm-boot` 与全量 smoke。

## 11. 需要审核的决策点

1. **配置形态**：`[virtio]` 顶层表 + 每设备子表（`[virtio.rng]`、`[virtio.vsock]`、…），`[storage] controller = "virtio-scsi"` 复用现有 disks/cdroms；是否同意？
2. **默认开关**：所有新设备默认 `enabled = false`（除显式配置），不影响 21 OS 回归；是否同意？
3. **PCI 设备 id**：modern-only（`0x1040 + type`，rev 1，subsystem_id = device_id），不做 transitional/legacy；是否同意？
4. **virtio-fs 与 9p 共存**：两者都做，还是先 9p 稳定后再决定 fs？（用户已明确 1–9 全做，我按都做排期）
5. **virtio-iommu 范围**：第一版只对显式 `devices` 列表做 DMA 翻译 + VIOT 表，默认关闭；是否接受？
6. **vhost 范围**：第一版只做 vhost-user 协议层 + 外部后端（不依赖 `/dev/vhost-*`），内核 vhost 作为可选 feature；是否接受？
7. **新增 OS smoke**：在 `easy-hypervisor-vm` 增加 `os/linux-virtio-extras.toml`（一个 guest 同时启用 rng/serial/vsock/9p/scsi/fs 中的多项，串口断言各设备 probe 成功）还是每个设备单独一个 smoke 清单？（我建议 2 个清单：`linux-virtio-a` = rng+serial+vsock+9p，`linux-virtio-b` = scsi+fs+pmem+mem）
8. **vhost-user 内存后端**：需要把 guest RAM 以 memfd 方式创建才能传 fd（当前默认 anonymous）；`[memory] backend = "memfd"` 已存在，vhost-user 是否要求该 backend（配置校验强制）？

审核通过后我按 M0 → M9 顺序开始，每完成一个里程碑汇报测试与 CI 证据。
