# AppleSMC 报告：能否合并进 `isa-applesmc`，以及 ISA/新实现路线

> 背景：本轮 Shape A 加载器（无 OpenCore）到达 macOS 14 桌面的最后一个阻塞是
> `-device isa-applesmc,osk=...`（见 `docs/rust-macos-loader.md` §7）。
> 本报告回答两个问题：
> 1. 这个设备能否合并进 `isa-applesmc`（以及 easy-hypervisor 里已有的 `applesmc.rs`）？
> 2. ISA 是不是老路径？有没有更新的 AppleSMC 实现方式？

## 1. 结论摘要

1. **能合并，而且本质上已经是同一个设备。** easy-hypervisor 已有 `applesmc.rs`
   （PIO 0x300/0x304/0x31e，OSK/REV/NATJ/MSSP/MSSD，直接接 `device_io.rs`），它就是从
   QEMU `hw/misc/applesmc.c` 移植的。Shape A 里用 QEMU 的 `isa-applesmc` 只是验证“有 SMC
   就能过 DSMOS”；Shape B 在 ehyp 里**不需要新增第二种 SMC 设备**，只需把现有 `AppleSmc`
   补齐并接到 ACPI。
2. **当前 ehyp 的 `applesmc.rs` 还不足以直接跑 Shape B**：DSDT 里没有 `APP0001` 设备节点
   （qemu 是 `-device isa-applesmc` 时由 `build_applesmc_aml` 自动生成 `SMC` 节点），
   所以即使 `[input] applesmc = true`，macOS 的 `AppleSMC.kext` 也匹配不到；另外只实现了
   `READ` 命令、没有 `#KEY`/`GET_KEY_BY_INDEX`/`GET_KEY_TYPE`/`WRITE`、没有
   snapshot/restore/reset、缺 feature 检查。
3. **ISA 不“老”，但 PMIO 0x300 是 1st-gen SMC 协议。** 这里的 “ISA” 只是 QEMU 的
   `ISADevice` 挂载方式（LPC/eSPI 桥后面的传统 I/O 端口），并不是 ISA DMA/老式插卡。
   x86 q35 的 LPC 桥今天仍然在解码 0x300 这类端口；ehyp 本来也没有 ISA 总线对象，只是在
   `device_io.rs` 里直接 PIO 分发，所以“合并进 isa-applesmc”在 ehyp 里就是“合并进
   `applesmc.rs`”。
4. **更新的实现方式有三条**，按代价/风险排序：
   - **扩展 PMIO 协议 + 完整 key store**（QEMU 上游 2026-07 的 v4 补丁系列、VirtualSMC
     PMIO）：仍是 0x300 端口，但支持 `WRITE`/`GET_KEY_BY_INDEX`/`GET_KEY_TYPE`、`#KEY`
     计数和 iMac20,1 风格的键表。这是 macOS 15+ 避免 `PerfPowerServices` 键枚举风暴的
     正路，改动最小。
   - **2nd-gen MMIO SMC**（VirtualSMC V2/V3、真实 Apple SMC 的 64 KB 窗口
     `0xFEF00000`，寄存器布局在 VirtualSMC `AppleSmc.h`）：可以做成一个 PCI 设备
     （`106b:1185`，AppleSMC.kext 有 `IONameMatch pci106b,1185` 的 personality）或 LPC
     设备，完全走 MMIO 而不是端口 I/O。更“现代”，但要实现页/状态区和中断事件语义，
     工作量和回归面大得多。
   - **Guest 侧 VirtualSMC.kext**（OpenCore 现在注入的那个）：不需要硬件 SMC，由 kext
     自带 OSK 和完整 key store；但它与硬件 `isa-applesmc` 会互相“让位”，而且对 macOS 26
     的旧版本有重启路径 panic 的报告。对“去掉 OpenCore/去掉外部 kext”的目标来说这是
     倒退，只适合作为对照。
   - 不存在标准的 `virtio-smc`：AppleSMC.kext 只匹配 ACPI `APP0001`（或 PCI
     `106b:1185`），没有 virtio 协议。
5. **建议路线**：短期保持 PMIO/0x300（与 macOS 14 已验证的 qemu 行为一致），在
   `applesmc.rs` + `acpi_aml.rs` 里补齐：ACPI `SMC` 节点、命令/键表、状态快照与复位、
   feature 缺失报错；把 MMIO/PCI SMC 作为后续可选模式，而不是现在替换默认路径。

## 2. 现状盘点（代码级）

### 2.1 QEMU `isa-applesmc`

QEMU `hw/misc/applesmc.c`（当前 master 实测）：

- 设备类型 `isa-applesmc`，`iobase` 默认 `0x300`，注册三个 1 字节端口：
  DATA `+0x00`、CMD/STATUS `+0x04`、ERR `+0x1e`。
- 命令只接受 `READ=0x10`；`WRITE=0x11`、`GET_KEY_BY_INDEX=0x12`、
  `GET_KEY_TYPE=0x13` 都落到 `ST_1E_BAD_CMD`。
- 键表只有 6 个：`REV `、`OSK0`、`OSK1`、`NATJ`、`MSSP`、`MSSD`（其中 `MSSD`
  字面量 `"\0x3"` 实际被截断成 0，上游补丁也提到了这个 bug）。
- ACPI：`build_applesmc_aml` 在 qemu 生成的 DSDT 里加
  `Device(SMC) { _HID = EISAID("APP0001"); _STA = 0xB; _CRS = IO(0x300,0x300,1,0x20) + IRQ6 }`。
- 不支持 IRQ/事件队列（注释明说 “does not support IRQ”）。

macOS 的 `AppleSMC.kext`（从 `BootKernelExtensions.kc` 的 Info.plist 读出）匹配两种
provider：

- `IOProviderClass = IOACPIPlatformDevice`、`IONameMatch = APP0001`（对应 ACPI SMC 节点）；
- `IOProviderClass = IOPCIDevice`、`IONameMatch = pci106b,1185`（PCI SMC 扩展卡）。

本轮 Shape A 的 `sb20.txt` 证明：加了 `-device isa-applesmc` 后，qemu 的 DSDT 里出现
`SMC`，XNU 日志出现 `AppleSMC::start(SMC) <1>`、`SMCWatchDogTimer`、
`KextAudit::start(AppleSMC)`、`Dont_Steal_Mac_OS_X::start` → `DSMOS has arrived`，随后
`IOConsoleUsers`/WindowServer 起来。

### 2.2 easy-hypervisor 现有 `applesmc.rs`

`crates/easy-hypervisor-vmm/src/applesmc.rs`：

- 端口/协议与 qemu 一致：`DEFAULT_IOBASE=0x300`，`owns()` 只认 `0x300/0x304/0x31e`
  （`applesmc.rs:83`），`READ_CMD=0x10`（`:21`），键表 6 个（`:60-66`）。
- 状态机基本逐行对应 qemu 的 `read_pos`/`data_pos`/`status`/`status_1e`。
- 接入点：
  - `device_io.rs:166-175`（OUT）和 `:424-433`（IN）；
  - `devices.rs:160-163` 字段 `applesmc: Option<AppleSmc>`（`#[cfg(feature = "dev-applesmc")]`）；
  - `machine_pc.rs:1436-1441` / `:2008-2013`：`config.input.applesmc` 为真时 new 一个实例；
  - `machine_create.rs:414-415`（microvm 路径恒为 `None`）；
  - 配置字段 `crates/easy-hypervisor-config/src/lib.rs:576-578`（`[input] applesmc`）；
  - feature `dev-applesmc` 在 `crates/easy-hypervisor-vmm/Cargo.toml:36,71,150`，
    默认 `full` 包含。
- **缺口**（对照 qemu 和 Shape B 需求）：
  1. **ACPI 没有 `SMC` 节点。** `acpi_aml.rs:933` 的 `aml_lpc_with_serial()` 只挂了
     `aml_serial()` + `aml_rtc()`（`:976-978`），`acpi.rs:462-490` 也没有 SMC。没有
     `APP0001`，AppleSMC.kext 不会 probe。`sb20.txt` 里 `SMC` 是 qemu 的 DSDT 提供的，
     不是 ehyp 的。
  2. **只支持 READ**：缺 `WRITE (0x11)`、`GET_KEY_BY_INDEX (0x12)`、
     `GET_KEY_TYPE (0x13)`、`#KEY` 和较完整的键表。macOS 14 目前能过，但 macOS 15+
     的 `PerfPowerServices` 会枚举 key space，稀疏键表会导致每秒上万次重试（见 §3.2）。
  3. **事件/中断端口 0x31f 未建模**，`owns()` 也只覆盖 3 个端口；真实 ACPI `_CRS`
     声明 0x300..0x31f（32 字节）。AppleSMC 14 目前只访问 3 个端口，所以能工作。
  4. **读路径小问题**：`device_io.rs:428-430` 对多字节 IN 用 `smc.read(addr + i - 0x300)`，
     若 guest 用 `insb` 连读数据端口会读到 `+1/+2` 偏移而不是重复读数据端口（单字节
     `inb` 路径不受影响）。
  5. **没有 snapshot/restore/reset**：`devices.rs:185-215` 的 `snapshot_state` 和
     `:292-330` 的 `restore_state` 都没有 `applesmc`，`reset_devices`（`:1075-1092`）
     也不重置 SMC 状态机；重启/快照后 SMC 状态可能残留。
  6. **feature 缺失时静默忽略**：`machine_pc.rs` 只在 `#[cfg(feature = "dev-applesmc")]`
     分支里读 `config.input.applesmc`，没有像 AHCI/NVMe 那样调用
     `device_support::missing("dev-applesmc", ...)`，剪裁构建会悄悄没有 SMC。
  7. **OSK 固定为常量** `DEFAULT_OSK`（`:33-34`），没有配置项（qemu 是 `-osk=` 参数）。

### 2.3 OpenCore 的 VirtualSMC

OpenCore 配置注入 `VirtualSMC.kext`（依赖 `Lilu.kext`），它在 guest 内核里提供
`VirtualSMC` 服务并伪装成 SMC provider，支持 PMIO 和 MMIO 两套协议、完整 key store。
本轮的 Shape A 实验证明：**只要硬件侧有 `APP0001` + 6 个键，macOS 14 不需要 VirtualSMC
就能过 DSMOS 到桌面**。这与“去掉外部 kext”的目标一致。

## 3. 问题 1：能合并进 `isa-applesmc` 吗？

### 3.1 在 QEMU 语境下

`isa-applesmc` 已经是 QEMU 唯一的 AppleSMC 设备；`-device isa-applesmc,osk=...` 把
“端口设备 + ACPI SMC 节点 + OSK”打包在一起。不存在“再合并一个别的设备进去”的问题；
要扩展就是在 `hw/misc/applesmc.c` 里加命令/键表（即 §3.2 的上游补丁方向）。

### 3.2 在 easy-hypervisor 语境下（重点）

可以合并，且**应该合并到现有 `applesmc.rs`**：

- ehyp 没有 ISA 总线对象，`applesmc.rs` 就是一个 `Option<AppleSmc>` + `device_io` 里的
  端口分发。它已经具备 QEMU 版的行为；要让它真正被 macOS 使用，需要补的是
  **ACPI 描述**和**协议完整度**，不是新设备模型。
- 具体合并清单（建议按此顺序做）：
  1. **ACPI**：在 `acpi_aml.rs` 加 `aml_smc()`，生成
     `Device(SMC) { Name(_HID, EISAID("APP0001")); Name(_STA, 0xB); Name(_CRS, IO(0x300..0x31f, DECODE16) + IRQ6) }`，
     在 `aml_lpc_with_serial()`（或 `aml_pci_host_bridge` 的 LPC 子树）里按
     `config.input.applesmc` 条件挂载。形状与 qemu `build_applesmc_aml` 对齐：
     `_STA=0xB`、IO 长度 0x20、IRQ6（当前 ehyp 没有占用 IRQ6；`cmos.rs` 只是把
     floppy type 设为 0，没有 FDC 驱动竞争）。
  2. **协议**：在 `applesmc.rs` 增加 `WRITE/GET_KEY_BY_INDEX/GET_KEY_TYPE`、`#KEY`、
     `$Num` 和 iMac20,1 风格键表（参考 QEMU 2026-07 v4 补丁的键集合和
     VirtualSMC `AppleSmc.h` 的状态/结果码）；未知 key 的 READ 返回零长度或按协议返回
     `NOEXIST` 需按 macOS 版本 A/B。`MSSD` 修正为 `0x03`。
  3. **事件端口**：可选地建模 0x31f（EVENT）和状态位；先用 trace 统计 macOS 14 是否读它，
     没有读就不急着加。
  4. **快照/复位**：把 `AppleSmc` 的 `cmd/status/status_1e/last_ret/key/read_pos/data_*`
     序列化进 `Devices::snapshot_state`/`restore_state`，并在 `reset_devices` 里重置。
  5. **配置/构建**：`config.input.applesmc` 为真但未编译 `dev-applesmc` 时返回
     `device_support::missing("dev-applesmc", "AppleSMC")`；可选加 `[input] applesmc_osk`
     或沿用常量；把 `owns()` 与 `_CRS` 对齐（0x300..0x31f 或至少 3 个已实现端口）。
  6. **读路径**：`device_io.rs` 的 IN 对 DATA 端口固定用 offset 0，而不是 `addr+i`。
- 结论：**合并不是障碍；缺口是 ACPI 节点和协议/状态维护。** 按上面 1+2 做完，ehyp 的
  `applesmc.rs` 就能在 Shape B（VMM 直接启动 XNU）里替代 QEMU 的 `isa-applesmc`。

## 4. 问题 2：ISA 是否老旧？有没有更新的 AppleSMC 实现方法？

### 4.1 “ISA” 在这里的含义

- QEMU 的 `isa-applesmc` 继承 `ISADevice`，只是因为它挂在 q35 的 LPC/ISA 桥上；
  x86 的 LPC/eSPI 桥至今仍解码 0x300 这类传统 I/O 端口，**不是废弃总线**。
- 真正“老”的是 **PMIO 协议本身**：它是 1st-gen SMC（H8S 时代）的端口协议；2nd-gen
  SMC（ARM 控制器）同时提供 PMIO 和 MMIO，3rd-gen（T2）在 bridgeOS 里。
- 对 ehyp 来说更没有“ISA 依赖”：`applesmc.rs` 只是 PIO 端口读写，没有 ISA DMA/IRQ
  模型。把它叫 “isa-applesmc” 只是沿用 QEMU 的命名。

### 4.2 三种更新/替代实现

| 方案 | 接口 | 优点 | 代价/风险 | 现状 |
|---|---|---|---|---|
| **扩展 PMIO** | 0x300 端口，READ/WRITE/GET_KEY_BY_INDEX/GET_KEY_TYPE + `#KEY` + 键表 | 与现有 qemu/ehyp 代码同构；macOS 10.4–15/26 都支持；改动小 | 仍是端口 I/O；要维护键表；不解决“完全无硬件 SMC” | QEMU 上游 2026-07 有 v4 补丁系列（尚未知是否合入）；VirtualSMC PMIO 已实现 |
| **2nd-gen MMIO SMC** | 64 KB MMIO `0xFEF00000`（VirtualSMC `SMC_MMIO_BASE_ADDRESS`），寄存器 KEY/TYPE/DATA_SIZE/ATTR/CMD/RESULT/LOG，状态区 `0x4000`、KEY_STATUS `0x4005` | 更接近现代 Mac；不依赖 0x300 端口；可作为 PCI `106b:1185` 设备（AppleSMC.kext 有该 personality） | 要实现完整的 MMIO 寄存器/状态语义和事件/中断模型；当前没有 QEMU 设备可对照；回归面大 | VirtualSMC V2/V3 有实现；QEMU 无内置 MMIO SMC 设备 |
| **Guest kext VirtualSMC** | 内核里伪装 SMC provider | 不需要任何硬件 SMC，键表最全，可带 OSK | 需要 Lilu/VirtualSMC（外部 kext）；与硬件 SMC 同时存在会让 VirtualSMC 让位；macOS 26 旧版本在 stub 上有重启路径 panic 报告 | OpenCore 默认做法；与“去 OpenCore/去外部二进制”目标相悖 |
| virtio-smc | 无 | — | AppleSMC.kext 没有 virtio 匹配，不存在标准 | 不可行 |

补充：

- **QEMU 上游补丁**（2026-07 v4，标题 `hw/misc/applesmc: fix GET_KEY_BY_INDEX iteration
  and populate Apple SMC key set`）给出的动机与 macOS 15+ 实测：只读 6 个键时
  `PerfPowerServices` 的 `-[PLSMCMetricsAgent getAllKeys]` 会无限重试
  `GET_KEY_BY_INDEX`，导致 ~22,000 次/秒 PIO、kernel_task/WindowServer 高 CPU；
  实现 `GET_KEY_BY_INDEX` 到 `0xB8`（BAD_INDEX）并补 `#KEY`/键表后消失。macOS 14
  当前未观察到该风暴（`sb20.txt` 无 `SMC` 错误），但升级到 15+ 就会遇到，所以
  `applesmc.rs` 的键表/命令扩展是值得提前做的。
- **MMIO 细节**（VirtualSMC `AppleSmc.h` / `kern_mmio.cpp`）：MMIO 窗口 0x10000，
  主区 `0x0000-0x3FFF` 只读、状态区 `0x4000-0x4FFF` 通过页保护捕获读写
  （读 `0x4005` 取 KEY_STATUS、`0x4000` 取 EVENT_STATUS），固定区 `0x78` 起是
  KEY/INDEX/DATA_SIZE/ATTR/CMD/RESULT/LOG，数据在 `0x00` 起的可变区；命令码与
  PMIO 相同（0x10/0x11/0x12/0x13/0x14）。在 ehyp 里可以用 `virtio`/`mmio_device`
  或一个 PCI BAR 0 暴露，但 AppleSMC.kext 的 PCI 路径会调用
  `mapDeviceMemoryWithRegister(16)`（BAR0），需要把设备做成 `106b:1185` 的
  `IOPCIDevice` 并让 BAR0 指向这 64 KB。
- **当前 Shape A 的目标是 macOS 14**，PMIO + 6 键已经实测到桌面；因此不建议现在
  切 MMIO。合理路线是：默认 PMIO（补齐协议/ACPI），把 MMIO/PCI SMC 作为后续
  `[input] applesmc_mode = "pmio" | "mmio"` 的增量工作。

### 4.3 关于 OSK 与许可

OSK 是 Apple 的版权字符串，QEMU 要求 64 字节且校验长度；ehyp 目前硬编码
`DEFAULT_OSK`。如果未来要发布镜像/配置，建议把 OSK 做成配置项（与 QEMU `-osk=` 等价），
并保持“仅 Apple EULA 范围内的研究、不发布 macOS”的约束（见 `docs/rust-macos-loader.md`
§4）。

## 5. 建议的落地顺序

1. **P0（让 Shape B 的 ehyp SMC 真正工作）**
   - `acpi_aml.rs`：`aml_smc()` + `aml_lpc_with_serial` 按 `config.input.applesmc` 条件
     挂 `SMC` 节点（`APP0001`，`_STA 0xB`，`IO 0x300..0x31f`，IRQ6）。
   - `device_io.rs`：修正 DATA 端口多字节读；`owns()` 与 `_CRS` 对齐。
   - `machine_pc.rs` / `machine_create.rs`：缺 `dev-applesmc` feature 时报错。
   - 用 Shape A 加载器在 ehyp（Shape B 前先验证 `applesmc=true` 的 q35+OVMF）跑
     `macos14-slim`，确认 `AppleSMC::start` / `DSMOS has arrived` / 桌面。
2. **P1（协议完整 + 快照）**
   - 加 `WRITE`/`GET_KEY_BY_INDEX`/`GET_KEY_TYPE`/`#KEY` 和 iMac20,1 键表；`MSSD=0x03`。
   - `AppleSmc` 的 `snapshot_state`/`restore_state`/`reset`。
   - 用 trace 确认 macOS 14 是否访问 0x31f 事件端口，再决定是否建模。
3. **P2（可选 MMIO/PCI SMC）**
   - 以独立模式实现 64 KB MMIO + `106b:1185` PCI 设备；先与 PMIO A/B，再决定默认。
   - 在此之前不引入 VirtualSMC/Lilu 作为依赖。

## 6. 参考

- QEMU `hw/misc/applesmc.c`（master，端口/键表/`build_applesmc_aml`）。
- QEMU 邮件列表补丁系列：`[PATCH v4 0/2] hw/misc/applesmc: fix GET_KEY_BY_INDEX iteration
  and populate Apple SMC key set`（2026-07）。
- VirtualSMC：`Docs/SMCBasics.txt`、`VirtualSMCSDK/AppleSmc.h`、`kern_mmio.cpp`、
  `kern_vsmc.cpp`（PMIO/MMIO 协议、`0xFEF00000`、`#KEY`、`$Num`）。
- `docs/rust-macos-loader.md` §7（本轮桌面证据与复现配方）。
- ehyp 代码：`crates/easy-hypervisor-vmm/src/applesmc.rs`、`device_io.rs`、
  `devices.rs`、`machine_pc.rs`、`machine_create.rs`、`acpi_aml.rs`、`acpi.rs`、
  `crates/easy-hypervisor-config/src/lib.rs`。
