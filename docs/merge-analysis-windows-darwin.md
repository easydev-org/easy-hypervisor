# 分支差异分析：`feat/ahci-real-disk`（我们，`171a9de`）vs `feat/windows-darwin`（远端 `origin/feat/windows-darwin`，`74e0553`）

> 目的：在把 Windows/macOS 能力融入现行架构（DevicePlan + 设备 feature + framebuffer/input 中立类型）之前，
> 先列清两边各自做了什么、哪些是独有的、哪些是“分别实现但目标重合”的。
> 结论先行：**不能整分支 merge**，两边在 11 个文件上有文本冲突，而且在 10+ 个方向上各自独立实现了同一件事
> （PS/2、IRQ1、VGA RAMFB、RTC ACPI、virtio-net legacy notify、daemon 输入注入等）。应按“能力”逐项移植，
> 每项落到我们的 DevicePlan / feature / 中立类型上。

## 1. 基本数据

| 项 | 数值 |
|---|---|
| merge-base | `4d0e7b8`（refactor(cli/daemon): split daemon.rs） |
| 我们 HEAD | `171a9de` |
| 对方 HEAD | `74e0553` |
| 我们独有的提交 / 其中代码提交 | 111 / 93 |
| 对方独有的提交 / 其中代码提交 | 242 / 161 |
| 我们代码改动（vs base） | 46 files, +6829 / -800 |
| 对方代码改动（vs base） | 41 files, +7618 / -194 |
| 双方都改过的文件 | 19 个 |
| `git merge-tree` 文本冲突 | 11 个文件：`daemon.rs`、`input_map.rs`、`device_io.rs`、`devices.rs`、`lib.rs`、`machine_create.rs`、`machine_pc.rs`、`pci.rs`、`vga.rs`、`virtio_gpu.rs`、`virtio_pci_gpu.rs` |
| 对方独有的新模块 | `xhci.rs`(3478 行)、`pflash.rs`(216)、`applesmc.rs`(236)、`gdbstub.rs`(313)、`res/vgabios-{stdvga,virtio,bochs-display}.bin` |
| 我们独有的新模块 | `device_plan.rs`、`q35_plan.rs`、`device_support.rs`、`framebuffer.rs`、`input.rs`、`pvh.rs`、`multiboot.rs`（以及 feature 拆分） |

> 注意：对方分支**没有**我们的 `device_plan.rs`/`q35_plan.rs`/`framebuffer.rs`/`input.rs`/`pvh.rs`/`device_support.rs`
> 及设备 feature 拆分；我们分支**没有** `xhci.rs`/`pflash.rs`/`applesmc.rs`/`gdbstub.rs`/`res/`。
> 直接 merge 会同时丢掉双方的架构改动（冲突解决时只能二选一），所以必须手工移植。

## 2. 我们独有的功能（`feat/ahci-real-disk`）

### 2.1 架构（核心，必须保留）
- **DevicePlan / Q35Layout**（`device_plan.rs` + `q35_plan.rs`）：slot / INTx / GSI / `_PRT` 的唯一来源，构造期检测冲突；`mechanical` 单测 6 个（含 `ENV_LOCK` 串行化）。
- **中立类型**：`framebuffer.rs`（`Framebuffer`/`SharedFb`，VNC、PNG、stdvga、virtio-gpu 共用）、`input.rs`（`InputEvent`，VNC/daemon/PS/2/virtio-input 共用）。
- **设备 feature 拆分**：`dev-virtio-{blk,net,gpu,input,balloon}`、`dev-vga`、`dev-ahci`、`dev-nvme`、`dev-e1000`、`dev-tpm`；`full` 全开、`minimal = ["kvm","boot-pvh"]`。
  - 缺设备时 `device_support::missing()` 明确报错，不是静默缺硬件。
  - 实测体积：full 3.17 MB，minimal 2.00 MB（-36.8%）；minimal 可启动 NetBSD PVH，拒绝 bzImage/Multiboot。
- **启动协议 feature**：`boot-pvh`（`pvh.rs`，ELF+Xen PHYS32_ENTRY，32-bit PM 进入）、`boot-bzimage`（`linux-loader/bzimage`）、`boot-multiboot`。
- **能力 feature**：`agent-protocol`（prost）、`disk-qcow2-zstd`（ruzstd）、`log-env-filter`；tokio/io-uring 保持非可选核心依赖。
- **Q35 默认、i440fx 显式 opt-in**（`config.chipset`），PIIX3 south-bridge 真实拓扑开关（`EASY_HYPERVISOR_PIIX3_TOPOLOGY`）。

### 2.2 启动/固件/ACPI（面向 9+1 个 OS 的 BIOS 路径）
- AHCI 真实 SATA/AHCI：SeaBIOS 枚举、IDENTIFY、DMA、SATAPI CD-ROM、ATAPI READ TOC/PMA/ATIP、AHCI INTx 真实 LEVEL、MSI cap（Haiku）、PIO Setup/D2H FIS 布局（ReactOS）。
- SeaBIOS legacy BIOS 路径：低 1 MiB shadow、VGA option ROM staging（`VGA_ROM_STAGE_ADDR` + ROM BAR）、`EASY_HYPERVISOR_VGABIOS`、VBE GETCAPS、VGA 8-bit indexed → RGB。
- ACPI：HPET 表修正（Sculpt）、`EHYP_MADT_QEMU`（qemu-q35 MADT 形状）、`EHYP_ACPI_RESERVED_PAGE`、`EHYP_BIOS_RSDP_LOADER`（SeaBIOS FSEG RSDP）、`EASY_HYPERVISOR_SEABIOS_FSEG_RSDP`（Hurd）、RSDP rev0（20 字节）+ 32-bit RSDT、MCFG（Redox）、ACPI-1.0/2.0 RSDP、PCIe extended config 返回 0、legacy PIC IRQ 路由 + BDA tick、PCI legacy config 0xCF8 option。
- VGA：16 MiB LFB @ `0xFD000000` 直接映射为 KVM memory region（零退出），stdvga PCI 身份对齐 qemu（ReactOS `bochsmp`）、BAR2 MMIO window 0x1000、8-bit paletted 支持。
- 其他：COM2 建模、FDC 窗口返回无设备、CMOS RTC periodic interrupt、i8042 0xC0/0xD0 返回字节、PS/2 aux 握手（reset/identify/enable）、PS/2 按键 make/break、IRQ1 边沿重触发、chrono?（无）、PIT/LAPIC timer 唤醒 HLT vCPU、e1000 82540EM/e1000e。

### 2.3 OS 回归证据（当前 HEAD 全部通过）
- Redox（默认 virtio-gpu → `redox login:`）、9front、Haiku（i440fx）、Hurd、KolibriOS（778,966 px）、ToaruOS（1,914,808 px）、Sculpt（785,770 px）、AROS（783,886 px）、ReactOS（402,753 px，与 qemu 一致）、BlissOS 16.9.7（OVMF + `EASY_HYPERVISOR_GPU_CLASS_VGA=1`，锁屏 1.10M px）。

## 3. 对方独有的功能（`feat/windows-darwin`）

### 3.1 新增设备模型（我们完全没有）
- **`xhci.rs`（3478 行）**：qemu-xhci（`1B36:000D`，class 0c:03:30，MSI cap @0x70）最小实现，两个 USB HID 设备（boot 键盘 + 绝对坐标 tablet），完整命令环/事件环/多中断器/端口状态机，HID SET_IDLE、GET_REPORT 等；`EASY_HYPERVISOR_XHCI` 开关，放 slot 7，GSI20（`PCI_XHCI_GSI`）。
- **`pflash.rs`（216 行）**：OVMF VARS 半区的 CFI pflash（可写 NVRAM，命令状态机），让 `QemuFlashDetected()` 认为 flash 可写，BootOrder 能持久化；退出时 `machine_run` 回写 vars 文件。
- **`applesmc.rs`（236 行）**：AppleSMC I/O 0x300（data/cmd/err），`EASY_HYPERVISOR_APPLESMC`，macOS XNU platform expert 需要。
- **`gdbstub.rs`（313 行）**：GDB stub（可选调试），带 `EASY_HYPERVISOR_GDB_PAUSE_AFTER` 自动 dump 崩溃 RIP/KiBugCheckData。
- **`res/vgabios-{stdvga,virtio,bochs-display}.bin`**：内置 option ROM，不依赖宿主 `/usr/share/seabios`。

### 3.2 输入路径（Windows/macOS 关键）
- PS/2 注入 API：`PS2_QUEUE`/`install_ps2_queue`/`inject_ps2_scancodes`、ASCII→set-1 scancode（`ps2_scancodes_for_char`）、`PS2_MOUSE_QUEUE`/`inject_ps2_mouse`。
- xHCI HID 注入：`XHCI_HID` OnceLock + `inject_hid_event(HidEvent)`，daemon `key`/`type`/`click`/`move` 同时走 PS/2 和 xHCI HID。
- i8042 AUX 鼠标数据流（3 字节包、按键位、E0/E1 前缀、`aux_pending`/`aux_buttons`）。
- PS/2 IRQ1 真实 LEVEL 保持（直接 `KVM_IRQ_LINE`），并在 0x60 被读走后释放；Windows `i8042prt` 才响应。
- `ehyp-input` 监听线程：每 20ms 检查输入队列，有事件就 kick BSP + `drive_irq_lines`（修 HLT 下输入不投递）。
- ACPI PNP0303 键盘节点（0x60-0x64 + LEVEL IRQ1 描述符 0x23），Windows 才加载 i8042prt；RTC `_HID` 改为 EISAID DWORD `0x41d00b00` + `_CRS` IRQ8；`\SB.CPUS (ACPI0010)` + `_SB.PCI0.PRES (PNP0A06)`（`EASY_HYPERVISOR_ACPI_CPUS`）。

### 3.3 显示（Windows/macOS 关键）
- **virtio-vga 形态**（`EASY_HYPERVISOR_GPU_VGA`）：`1af4:1050` rev1 class 0x0300，BAR0 = 8 MiB VGA VRAM，BAR2 = modern virtio windows（common 0x1000/isr 0x1800/device 0x2000/notify 0x3000, mult 4），BAR4 MSI-X，BAR6 vgabios-virtio ROM；BAR0 里带 Bochs DISPI 寄存器；`refresh_vga()`。
- **RAM-backed VGA framebuffer**（`EASY_HYPERVISOR_VGA_RAMFB`）：BAR0 直接是 KVM RAM（16 MiB），同时挂 `0xC0000000`（WindowServer 目标）和 `0x80000000`（XNU 控制台）两个窗口，`vga::refresh()` 选非空像素多的窗口回写 shared fb；daemon 截屏前调用 `vga::refresh()` / `virtio_pci_gpu::refresh_vga()`。
- PCI expansion ROM BAR（config 0x30）+ ROM 读取路径 + 我们已实现的 `rom_bar`/staging 类似（见重合）。
- `EASY_HYPERVISOR_VGA_ROM` / `EASY_HYPERVISOR_SERCON` / `EASY_HYPERVISOR_OVMF_ACPI`。

### 3.4 Windows/macOS 启动支持
- `EASY_HYPERVISOR_LOW_RAM_2G`：0-2 GiB 低 RAM + 4 GiB 以上高 RAM + 2-4 GiB PCI hole + 3 项 e820（qemu q35 内存图），DSDT `_CRS` 同步从 0x80000000 起；`CPUID 0x80000008` 物理地址 39→46 位（OVMF PhysMemAddressWidth=46）。
- `EASY_HYPERVISOR_DISK0_NVME`：主盘走 NVMe（Server 2025 只有 stornvme）；NVMe INTx irqfd GSI17；NVMe Async Event Request 保持 pending 不立即完成；CQ head 写回释放 INTx。
- `EASY_HYPERVISOR_DISK3_VIRTIO`（第三块盘 dev6/GSI19）；`EASY_HYPERVISOR_GPU_ALSO`（stdvga 之外再挂 virtio-gpu）。
- 0xCF9 暖复位：guest 写 0xCF9 → 请求复位 → BSP 重置到固件 reset vector（+ 可选设备模型 reset）。
- `EASY_HYPERVISOR_BLK_MODERN=1`：virtio-blk 默认改 modern-only（0x1042 rev1），transitional 变 opt-in；修 transitional 无 MSI-X 时 INTx 不触发（`legacy_irq`）。
- SMBIOS Type-16/17 按 `mem_mib`、Type-4 core count 按 `vcpus`；`EASY_HYPERVISOR_SMBIOS_QEMU` 身份；ACPI PM timer 基于 KVM guest clock（`233e941`）。
- virtio-net：`172.30.0.1:47590` 转发 + ARP 应答 `172.30.0.1`；legacy notify 按**写入的队列号**分发（不是 QueueSel）；modern TX notify 时 drain TX。
- `build_caps_at(...)`：virtio 公共 cap 构造支持自定义窗口偏移和 notify multiplier（virtio-vga 用）。
- 反向 agent 在 macOS 15 可用（`172.30.0.1:47590`）。
- 文档 `docs/windows-darwin-port.md`（2825 行，含 Win10/11/LTSC、macOS 14/15/26 证据）。

### 3.5 对方的目标状态（来自其文档）
- Win10 / Win11 / LTSC 桌面 + 时钟走动；macOS 14/15/26 登录桌面 + 时钟走动；反向 agent 在 macOS 15 可用。
- 已知遗留：Windows NetKVM 走 legacy 0.9.5 后重置未 TX；Server 2025 xHCI HID 枚举循环 SET_CONFIGURATION/GET_CONFIGURATION；pristine Server 2025 0x50 BSOD at EtwWrite；macOS 26 登录后首帧不唤醒（EP_IN residual 修复后可控）。

## 4. 分别实现但重合/冲突的功能（重点）

> 这些是“两边各自为解决同一个问题做了不同实现”的地方。移植时必须明确取舍，否则两份代码会互相打架或出现两套 env 开关。

| # | 能力 | 我们的实现 | 对方的实现 | 关系/建议 |
|---|---|---|---|---|
| 1 | PS/2 键盘注入 | `input_map` 把 InputEvent 入 `ctl.input`；`devices.rs` 在 `drive_irq_lines` 里映射 `linux_keycode_to_ps2` 并 `i8042.push_key`（commit `870b6e6`）；`notify_wake()` | `PS2_QUEUE` 全局队列 + `inject_ps2_scancodes` + `ps2_scancodes_for_char`（ASCII 直接转 set-1），daemon `key/type` 直接调用；另有 `inject_hid_event` | **重合**。保留我们的 InputEvent/队列抽象，吸收“ASCII/scancode 映射 + 字符级注入”，统一到 `input.rs` 的注入函数，避免两套队列 |
| 2 | PS/2 IRQ1 唤醒 | `devices.rs` 每 loop 对 i8042 OBF 轮询，500µs 节流重发 `inject_irq(1,true)` + `pit_pic.set_line` + `set_irq_line`（`8225375`/`70e6f75`） | `device_io.rs` 直接 `KVM_IRQ_LINE` LEVEL 保持，读 0x60 后释放（`74e0553`）；另加 `kbd_irqfd`、split 路径 fallback | **重合**。两边都解决“Windows 只收一次边沿/不响应”。应保留我们单一 IRQ 原语，参考对方的“level 保持到读走 0x60”语义，补 `kbd_irqfd` 并写单测 |
| 3 | i8042 AUX 鼠标握手 | `i8042.rs` `aux_command` 只做 reset/identify/enable 的 ACK/ID 应答（`9a777ed`） | 同上有握手 + **完整 3 字节 AUX 鼠标数据流**、`aux_pending`/`aux_buttons`、`inject_ps2_mouse`、0xE0/0xE1 前缀、IRQ12 | **重合+扩展**。把对方的 AUX 数据流叠加到我们的 i8042 上，鼠标注入接 `input.rs` |
| 4 | daemon 输入注入 | `input_map.rs` 已有 key/type/click/move + `notify_wake`；daemon 已拆分 `wire.rs`/`fork.rs` | 同文件加：xHCI HID、PS/2 scancode、click/move 也发 PS/2 鼠标、修 “ctl.input 无消费者” 黑洞、`ehyp-input` 监听线程 | **重合**（同一 bug 两边都修）。按我们的 `daemon.rs` 拆分结构移植对方的 HID/PS2 双路投放；监听线程可作为 `machine_run` 的通用唤醒机制 |
| 5 | 可写 VGA framebuffer（零 MMIO 退出） | stdvga LFB 16 MiB @ `0xFD000000` 映射为 KVM memory region（`ad48515`），`lfb_shared()` + daemon 调 `refresh_screenshot()` | RAMFB 16 MiB 双窗口 @ `0xC0000000`/`0x80000000`（`EASY_HYPERVISOR_VGA_RAMFB`），`vga::refresh()` 全局镜像 + `refresh_vga()` | **重合**（同一思想，不同地址/触发方式）。保留 `framebuffer::SharedFb`；把 RAMFB 做成 `dev-vga` 内的可选模式（`new_ram_backed`），地址从 env/device plan 来，refresh 统一走一个 trait/函数 |
| 6 | VGA option ROM | vgabios 从宿主 `/usr/share/seabios` 读取，放 `VGA_ROM_STAGE_ADDR`，`rom_bar()` 返回高地址；SeaBIOS 低端 ROM 路径（`0ec385e` 等） | 内置 `res/vgabios-*.bin`；PCI expansion ROM BAR + `config 0x30` 读取；`EASY_HYPERVISOR_VGA_ROM` | **重合**。内置 bin 可保留（摆脱宿主依赖），但必须走我们 DevicePlan/ROM BAR 既有机制；不要两套 ROM 读取路径 |
| 7 | virtio-gpu 兼容 VGA | `EASY_HYPERVISOR_GPU_CLASS_VGA=1` 只改 class 0x0300（BlissOS 用） | `EASY_HYPERVISOR_GPU_VGA` 真正 virtio-vga：BAR0 8 MiB VRAM + BAR2 modern 布局 + DISPI + ROM + `with_vga()` | **目标重合、实现不同**。合并为一个 `DisplayKind::VirtioVga`（或 `VirtioGpuVga`），class=0x0300 是整个形态的一部分；保留我们 `EASY_HYPERVISOR_GPU_CLASS_VGA` 作为兼容别名或映射 |
| 8 | RTC ACPI 节点 | `aml_rtc()`：`_HID` 字符串 `"PNP0B00"` + 我们 Hurd/Sculpt 的 RSDP/表布局 | `_HID` EISAID DWORD `0x41d00b00` + `_CRS` IO 0x70..0x77 + IRQ8（`f5c8b91`，macOS 必需） | **同一节点，不同编码**。需 A/B：EISAID 形式对 Hurd/Sculpt/9 OS 是否兼容；改成对方形式后跑全回归，或按 guest 能力用一个 DSDT 变体（但不应长期留两套） |
| 9 | virtio-net legacy notify | 按 `legacy_queue_select` 分发（`virtio_pci_net.rs`，base 起就是这样） | 按写入值 `qidx` 分发，且 modern notify 时若 idx==1 调 `process_tx`（`824a2f9`） | **同一函数，对方是 bug fix**。直接吸收对方修复（我们目前缺），补我们 9 OS 回归（尤其靠 virtio-net DHCP 的） |
| 10 | virtio-net 反向 agent 地址 | 仅 `10.0.2.2:47590`；`DEFAULT_REVERSE_PORT` 在 `net_forward.rs` | 追加 `172.30.0.1:47590` 转发 + ARP 应答 `172.30.0.1`（`56b4a3f`） | **扩展重合**。保留我们 `DEFAULT_REVERSE_PORT` 布局，加入 BRIDGE_IP 常量与 `gw_ip` 字段；需单测覆盖两个目的地址 |
| 11 | virtio-blk transitional/modern | 默认总是 transitional（0x1001，legacy BAR0 + modern BAR1）；`EASY_HYPERVISOR_BLK_LEGACY` | 默认 modern-only（0x1042 rev1），`EASY_HYPERVISOR_BLK_TRANSITIONAL` opt-in；修 transitional INTx 无 MSI-X 不触发（`193c17a`） | **同一设备，默认值相反**。需要决策：默认保持我们的 transitional（9 OS 已回归），吸收对方 INTx 修复；为 Windows/LTSC 提供 modern-only 开关（`dev-virtio-blk` 内配置项或 env） |
| 12 | PCI Power Management capability | 没有（我们没实现 PM cap） | 给 PCI 设备加 PM capability 修 macOS `PM waiting on pmDriverCallout`（`67c5074`）；xhci 后来又去掉 PM cap | **对方独有**，但落在共享 `pci.rs`。按设备 opt-in 加 trait 默认方法，不要全员默认 |
| 13 | 0xCF9 复位 | ACPI FADT 已声明 reset reg 0xCF9，但**没有**处理 guest 写 0xCF9 | 0xCF9 写触发 `request_reset()` + BSP `reset_to_vector()` + 设备 reset（`bd0012d`/`193c17a`） | **互补**（我们声明了但没实现）。移植到我们 `control.rs`（已有 `RESET_REQUESTED` 位置可放）+ `hv_kvm` 重置；注意与我们的 snapshot/pause 标志对齐 |
| 14 | 内存布局 / e820 / CPUID | 连续 0..3 GiB 单区、clamp 到 3 GiB；单条 e820；文档明确记录“2G low + high@4G 分裂会回归 OpenBSD”（这是我们的实测结论） | `EASY_HYPERVISOR_LOW_RAM_2G` 0-2G low + 4G high + 3 项 e820 + DSDT `_CRS` 0x80000000；CPUID phys bits 39→46 | **直接冲突**。默认保留我们的连续 3 GiB（9 OS 回归），`LOW_RAM_2G` 作为 opt-in 分支；phys bits 46 是否影响现有 OS 需 A/B；Q35Layout 需要把 `low_ram_2g` 纳入内存图决策 |
| 15 | ACPI DSDT 设备 | 我们：LPC + COM1 + RTC + power button + GED；ACPI0010/PNP0A06 没有；PNP0303 没有 | 对方：PNP0303 键盘、`\SB.CPUS`、`_SB.PCI0.PRES`、RTC EISAID、LOW_RAM `_CRS`、LEVEL IRQ1 描述符 | **部分重合（RTC）、部分互补（PNP0303/CPUS/PRES）**。PNP0303 与 LEVEL IRQ 应无条件并入（Windows 需要），CPUS/PRES 保留 opt-in or 默认看 A/B；`acpi_aml.rs` 两边都改了很多，合并需手工 |
| 16 | ACPI PM timer 时钟源 | 我们未改（用 host/wall clock 逻辑？见 `acpi_pm.rs`） | 基于 KVM guest clock（`233e941`） | **对方独有、低风险**，直接吸收并回归（Sculpt/ReactOS 对时间敏感） |
| 17 | 设备计划 / slot | `device_plan.rs` + `q35_plan.rs` 唯一来源：`SLOT_*` 常量、`_PRT` 派生 | 构造函数里手写 `br.add(0, N, ..)` + 手写 `pci_irqs.push((N,0,GSI))`：xHCI@7、applesmc(0x300 非 PCI)、pflash(VARS 区间)、GPU_ALSO@3、DISK0_NVME@2 | **必须重构进我们的架构**：新增 `SLOT_XHCI`（7 与 `SLOT_SPARE` 冲突需重新分配）、`SLOT_VGA_VGA`/`SLOT_GPU_ALSO`/`SLOT_NVME0`，`DisplayKind` 增加 `VirtioVga`，`SecondDisk`/`ThirdDisk`/`primary_disk` 纳入 plan，补 `q35_plan` 单测 |
| 18 | `net_forward.rs` | 文件在 base 后被我们重构过（`DEFAULT_REVERSE_PORT` 移到始终编译的 `net_forward.rs`、`anyhow`/`virtio-queue` 删除等） | 对方 diff 基于 base，直接合会有格式冲突 | 按语义手工移植 `gw_ip`/BRIDGE_IP，保持我们的模块边界 |
| 19 | 文档 | 我们：`published-disk-matrix.md`、`reactos-stop-analysis.md`、`sculpt-stop-analysis.md`、BlissOS 证据 | 对方：`windows-darwin-port.md`（2825 行）+ Windows/macOS 截图证据 | **互补**，两者都保留 |

## 5. 双方“文件所有权”清单（便于拆 commit）

### 仅对方修改（可直接按能力搬模块）
`xhci.rs`(新)、`pflash.rs`(新)、`applesmc.rs`(新)、`gdbstub.rs`(新)、`res/vgabios-*.bin`(新)、`firmware.rs`、`hv.rs`、`hv_easyos.rs`、`hv_kvm.rs`、`ioapic.rs`、`machine_ap.rs`、`nvme.rs`、`smbios.rs`、`virtio_blk.rs`、`virtio_net.rs`、`virtio_pci_blk.rs`、`virtio_pci_blk/legacy.rs`、`virtio_pci_blk_tests.rs`、`virtio_pci_common.rs`、`virtio_pci_net.rs`
（其中 `virtio_net.rs`/`virtio_pci_blk*`/`virtio_pci_common.rs`/`virtio_pci_net.rs` 虽文件只对方改了，但语义与我们的默认值/feature 边界直接相关，见第 4 节 #9-#11）

### 仅我们修改（对方没有，保留即可）
`Cargo.toml`/`Cargo.lock`、`cli/Cargo.toml`、`cli/main.rs`、`cli/daemon/wire.rs`、`cli/agent_service.rs`、`config/lib.rs`、`vmm/Cargo.toml`、`vmm/build.rs`、`agent_reverse.rs`、`ahci.rs`、`cmos.rs`、`device_plan.rs`(新)、`device_support.rs`(新)、`disk.rs`、`framebuffer.rs`(新)、`fw_cfg.rs`、`input.rs`(新)、`machine_create/build.rs`、`mmio_device.rs`、`multiboot.rs`(新)、`pvh.rs`(新)、`q35_plan.rs`(新)、`uart8250.rs`、`virtio_dev.rs`、`virtio_input.rs`、`vnc.rs`、`vp.rs`

### 双方都改（19 个，移植时重点手工合并）
`daemon.rs`、`input_map.rs`、`acpi.rs`、`acpi_aml.rs`、`acpi_tests.rs`、`control.rs`、`cpumodel.rs`、`device_io.rs`、`devices.rs`、`i8042.rs`、`lib.rs`、`machine_create.rs`、`machine_pc.rs`、`machine_run.rs`、`net_forward.rs`、`pci.rs`、`vga.rs`、`virtio_gpu.rs`、`virtio_pci_gpu.rs`
（其中前 11 个合并会直接文本冲突）

## 6. 建议的融合顺序（不 merge，逐项移植）

1. **独立设备模块 + feature + DevicePlan 登记**（低风险）
   - `xhci.rs` → `dev-xhci` feature，`SLOT_XHCI` 纳入 `q35_plan`（注意 `SLOT_SPARE=7` 与 xHCI@7 冲突，重新分配），`PCI_XHCI_GSI=20`，输入事件从 `input.rs` 分发；
   - `pflash.rs` + `firmware.rs` 返回 `vlen` + `machine_run` 退出回写 → `dev-pflash` 或 UEFI 路径一部分（需决定是否默认）；
   - `applesmc.rs` → `dev-applesmc`（PIO 0x300 接 `Devices`）；
   - `gdbstub.rs` → 可选调试 feature（不影响默认体积）。
2. **输入路径统一**（#1-#4）：`input.rs` 导出 `ps2_scancodes_for_char`/PS/2 队列/xHCI HID 注入；`i8042` 加 AUX 数据流；daemon 在 `wire.rs`/`fork.rs` 结构下把 key/type/click/move 同时送 virtio-input、PS/2、xHCI；补 `ehyp-input` 监听线程与 IRQ1 level 语义。
3. **网络**（#9-#10）：吸收 `virtio_pci_net` 写入队列号分发 + modern TX drain；`net_forward` 加 `172.30.0.1`/`gw_ip`；保留我们的 `DEFAULT_REVERSE_PORT` 位置。
4. **显示**（#5-#7）：把 `EASY_HYPERVISOR_GPU_VGA` 合并进 `DisplayKind::VirtioVga`，RAMFB 模式纳入 `dev-vga`，`refresh` 统一到 `framebuffer::SharedFb`；daemon 截屏前调用统一 refresh（不要散落 `vga::refresh`/`refresh_vga` 全局镜像，尽量走 `DevCtx`/`Devices` 句柄）。
5. **ACPI/内存/复位/存储**（#8、#11-#16）：
   - `acpi_aml.rs` 手工合并（PNP0303 + LEVEL IRQ1、RTC EISAID A/B、CPUS/PRES opt-in、LOW_RAM `_CRS`）；
   - `cpumodel` 39→46 phys bits A/B；`LOW_RAM_2G` opt-in 保留连续 3 GiB 默认；
   - `0xCF9` 复位进 `control.rs`/`hv_kvm.rs`；`acpi_pm` guest clock 吸收；
   - virtio-blk 默认保持 transitional，吸收 transitional INTx 修复，modern-only 作为开关；
   - NVMe AEN pending + INTx irqfd + `DISK0_NVME` 进 `q35_plan`；
   - SMBIOS Type-16/17/4 按配置。
6. **每步验证**：`cargo test --lib`（full + minimal）+ 现有 9+1 OS 回归 + Windows/macOS 实测（`/disks/work/verify/w10.toml`、`w11v.toml`、`ltscv.toml`、macOS 对应 toml / `mac15.vars`，证据目录 `/disks/work/verify/EVID-*`）。

## 7. 需要拍板的三个决策点
1. **`LOW_RAM_2G` 与 46 位物理地址**：默认保持连续 3 GiB（OpenBSD 回归是实测结论）、仅 Windows/macOS opt-in？还是两者都默认（需先回归 9+1 OS）？
2. **virtio-blk 默认形态**：保持 transitional（0x1001）默认（9 OS 已过），modern-only 作为 Windows/LTSC 开关？还是切到对方默认（0x1042）后全量回归？
3. **RTC ACPI `_HID` 编码**：改成 EISAID DWORD（macOS 必需）后是否仍满足 Hurd/Sculpt（它们依赖我们现有 ACPI 布局）——先 A/B 再定，尽量只保留一套 DSDT。
