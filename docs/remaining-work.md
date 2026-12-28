# 剩余工作清单与优先级（2026-12）

> **Round 18（2026-12-23）— 抽象缝第 1 步（Vm/IRQ/内存/快照 trait + 清单例）**：
> `hv.rs` 补全对象安全 `Hypervisor`/`Vm`/`Vcpu`/`VcpuState`；`KvmVm` 持有 GSI 路由，`init_irqchip`
> 接管 irqchip/PIT/clock；`control.rs` 去掉 `MPERF_FIX`/活跃 VM 注册表/路由表/AP raw fd，全部进
> `VmContext`（AP 状态改为 `Box<dyn VcpuState + Send>`）；删除 `guest_mem::CURRENT` 与 `input::XHCI_HID`，
> vhost-user 显式传每 VM `VmMemoryMap`，网络/串口/vsock/snd/vnc/gdbstub/blk worker 唤醒改为每 VM 回调；
> `hv_kvm::run()` 主路径处理 MPERF RDMSR（修复死代码）。快照升级 `EESNAP06`：中性 vCPU 状态、按 RAM
> region 保存/恢复（修 >3 GiB 越界）、irqchip 每个 blob 带 `(kind,len)` 自描述头 + PIT/clock 可选字节；
> `MemRegion.fd_offset` 写入 `SET_MEM_TABLE`。删除 `vga::RAMFB`/`virtio_pci_gpu::VGA_SHARED` 进程级镜像，
> 截图改走 `PciDeviceInfo::refresh_display()`（每 VM 的 `Devices::refresh_display()`）。验证：workspace
> 测试（vmm 407 passed）+ release 0 warning；pod 实测 microvm balloon、q35 kernel blk、q35 UEFI、SMP 2 CPU、
> 真实 virtiofsd e2e、4 GiB q35 快照/恢复与跨进程 `--restore`、ReactOS 桌面（474662 px）。
>
> **feat/ctrl（2026-12-24）— 新云桌面协议 `ehctrl` M1（`docs/ctrl-protocol.md`）**：
> 协议/线格式/状态机/WS 服务端手写零依赖（`crates/easy-hypervisor-vmm/src/ctrl/`：`protocol.rs`
> 帧与全部 type 编解码 + `MORE` 分片重组、`auth.rs` VIEW/CONTROL 常量时间 token、`keys.rs`
> W3C 键名→Linux keycode/USB HID、`session.rs` transport-neutral `CtrlSession` + 脏 tile 差分/缩放/
> 几何变更 Hello、`png.rs` store-only PNG、`ws.rs` RFC6455 + SHA1/base64、`fuzz.rs` 确定性 fuzz）；
> CLI 接线（`--ctrl-listen <addr>` / `--ctrl-token`，`GET /ctrl` WS 升级 + `GET /ctrl-ui` 最小浏览器
> UI；`VmBackend` 只读 VMM 设备：`VmControl.fb/hid/input/devices`，与 VNC 同层）。提交 `192b2d1`
> （设计）+ `8907663`（M1 实现）。
> 验证：vmm `ctrl::` 23 tests（含 fuzz）+ workspace 全量 `cargo test --workspace --locked --all-targets`
> 通过（vmm 447 passed / 2 ignored）；release 构建 0 warning；`x86_64-pc-windows-gnu` check 通过。
> pod 实测（`ehypdev-ctrl`，q35 + OVMF 4M + Redox 桌面镜像 1280×800，`--ctrl-listen 127.0.0.1:18080
> --ctrl-token secret`）：脚本 WS 客户端校验 101 + `Sec-WebSocket-Accept` + `ehctrl.v1` 回显；
> 初始 Hello（1280×800）；Auth 错 token→VIEW（输入/ConfigSet 被拒且画面不变）、正确→CONTROL；
> 输入经 xHCI HID + VIRTIO-INPUT 生效——`ArrowDown` 让 Redox bootloader 高亮移动，收到 6 个
> 64×64 脏 tile `VideoRaw` 且截图 hash 变化（`before/after` PNG 有效、CRC+inflate 校验通过）；
> Ping/Pong、ConfigSet（非法值拒绝不改配置；640×480 合法值顺序 Hello→ConfigAck→全帧 640×480）、
> KeyFrameReq 强制全帧、ShotReq PNG（1024×768/1280×800 CRC 校验）均通过。
> 已知限制（M1）：仅 raw BGRA（无 H.264/VP9/AV1，M3）；`hasAudio=0`（virtio-snd tee 留 M4）；
> 无 guest 剪贴板通道（ClipGet 返回空）；`--fork/--multi` 暂不启动 ehctrl；`/ctrl-ui` 为最小示例。
>
> **feat/ctrl 后续（2026-12-24）— Ubuntu 26.04 桌面实测 + 浏览器输入修复**：
> 用 GHCR 发布盘 `easy-hypervisor-os-compat:linux-ubuntu`（zstd 3.4 GiB → 64 GiB 稀疏 raw，GNOME 自动登录）
> 起 q35+OVMF 4M+`virtio-gpu` 1920×1080（guest 取 1280×832）+ xHCI USB 键盘/平板 + virtio-input；
> 经 `k3s` Service `sandbox/ehypdev-ctrl:18080` + 集群 `infra/caddy` 的
> `18080--ehypdev-ctrl.sandbox.10.199.64.20.nip.io`（TLS/WSS）在真实 Chrome 中验证：点击 canvas 后
> `Super` 打开 GNOME overview、键入 `terminal` 搜索出 Terminal 图标；串口日志确认 guest 枚举到
> `QEMU USB Keyboard`/`QEMU USB Tablet`（xHCI）与 virtio-input。修复 UI：键盘监听从 canvas 改为
> window（工具栏输入框除外，避免必须先精确点中 canvas）、Auth 成功自动聚焦、画布内本地指针标记
> （virtio-gpu 光标走 cursorq 不进 framebuffer）、提示条显示 `keyboard/mouse captured`；
> `keys.rs` 补 US 布局 shifted 符号（`!@#…?` → 物理键 + Shift）并更新单测。
> 验证：vmm `ctrl::` 23 tests、workspace 全量测试通过、release 0 warning、Windows check 通过。
>
> **feat/ctrl 后续（2026-12-24）— M3 H.264（OpenH264）+ WebCodecs**：
> 新增 `crates/easy-hypervisor-vmm/src/ctrl/h264.rs`（OpenH264 0.9，BSD-2，源码编译；ScreenContentRealTime +
> Bitrate 码控 + Baseline + keyint 60；BGRA→I420 用 OpenH264 `BgraSliceU8`；IDR 带 SPS/PPS）；
> 协议 `Video`(0x10) 帧头 `encode_video_header`/`VideoHeader`（display u8, codec u8, seq u64, pts_us u64）
> + `ENC_OPENH264=7`；会话 `CtrlConfig.codec/keyint`、`Hello` 广告 `CODEC_H264` + `codec_mask`、
> `HelloAck` 按客户端能力切 codec（H.264↔raw，切换先发新 Hello 再发帧，并强制 IDR）、`KeyFrameReq`
> 强制 IDR、`ConfigSet` 支持 `codec`/`encoder` 校验；`emit_h264` 复用 scratch，奇数尺寸偶数补齐；
> 无 `ctrl-h264` 构建自动回退 raw BGRA。CLI/`ctrl-ui.html`：`HelloAck` 携带首选 codec，WebCodecs
> `VideoDecoder`（`avc1.*` 从 SPS 提取，`EncodedVideoChunk` key/delta，`drawImage` 上屏，解码错误自动
> 请求 raw 回退）；修复 `TextDecoder` 与 decoder 变量重名。musl 静态构建：`.cargo/config.toml` +
> `scripts/musl-cxx.sh`（musl-gcc 作 C++ 驱动）+ `ctrl::cxx_shim`（`operator new/delete`、
> `__cxa_guard_*`、`__cxa_pure_virtual`）——`x86_64-unknown-linux-musl` 静态 6.7 MB 无 NEEDED。
> 实测（Ubuntu 26.04 GNOME 1280×832）：raw 整帧 4.26 MB；H.264 首 IDR ~24–37 KB、delta 0.3–45 KB
> （打字动画 5s 50 帧仅 171 KB，约 0.04 MB/s；编码 ~12 ms/帧@1280×832）；真实 Chrome 通过 nip.io
> WSS 打开 `/ctrl-ui`，WebCodecs 解码显示 GNOME、Super+输入 `terminal` 正常，解码错误回退 raw 路径
> 与 codec 切换（raw→H.264→raw）均实测通过。新增 `full-noh264` feature（raw-only 回退构建，
> 单测 24 passed）；musl 静态与 GNU release 均 0 warning；workspace 全量 451 passed（含 H.264 单测）。
>
> **feat/ctrl 后续（2026-12-24）— 去掉 raw 回退 + 无 token 开放模式**：
> `ctrl-h264` 构建只提供 H.264：`Hello.video.codec_mask` 只广告 H.264|PNG（不再含 raw），`codec_supported`
> 只认 H.264，`HelloAck`/`ConfigSet` 请求 raw 被忽略/拒绝，编码器初始化/编码失败只丢帧（记 warn），
> 绝不降级发 `VideoRaw`；`full-noh264` 构建仍 raw-only。`ctrl-ui.html` 同步：`HelloAck` 固定请求
> H.264，WebCodecs 不可用/解码失败只显示错误不请求 raw。部署去掉 `--ctrl-token`（空 token = auth
> 关闭，连接即 CONTROL，无需 secret）。实测（Ubuntu VM，`--ctrl-listen 0.0.0.0:18080` 无 token）：
> Hello `mask=0x11 active=H264 enc=OpenH264`；无 Auth 直接 PING/输入生效；Super 触发 12 帧 Video、
> 0 帧 raw；HelloAck/ConfigSet 请求 raw 被拒且不发 raw/Hello；真实 Chrome 页面 status 直接 CONTROL、
> 画面正常。测试：`ctrl::` 26 passed（h264）/ 24 passed（no-h264）；musl 静态 6.7 MB 无 NEEDED。
>
> **feat/ctrl 后续（2026-12-24）— 音频现状核查（ehctrl 音频 M4 尚未实现）**：
> 底层 virtio-snd 正常：Ubuntu 26.04 guest 枚举到 `card 0: SoundCard [VirtIO SoundCard] device 0:
> virtio-snd [VirtIO PCM 0]`、`/dev/snd/pcmC0D0p`，`lsmod` 有 `virtio_snd/snd_pcm`；`speaker-test -t sine
> -f 440` 写入 `[virtio.snd] sink="file:/disks/ctrlwork3/snd.pcm"`（2.6 MB），解析为 32-bit LE 立体声、
> 左声道过零 880 次/秒 = **440 Hz**，峰值正常。但 ehctrl 协议侧音频仍是占位：`Hello.caps` 无
> `CAP_AUDIO`（caps=0x1d）、`AudioBlock.hasAudio=0`，`AudioReq/AudioOff` 只置 `audio_on`，不产生
> `Audio(0x20)` 帧，也没有 `SndTap`/Opus 编码器/WebAudio；实测发 `AudioReq` 后 2s 内 0 个 0x20 帧。
> 另修复 `ctrl-ui.html` 解析 Hello display 条目偏移（7 字节而非 6 字节，状态栏此前误显示 raw）。
> 该轮测试中 pod 因在 64 GiB 磁盘上 `grep -a` 触发 OOMKilled，已重建 pod（IP 172.17.0.223）并恢复
> VM；后续大文件检索避免整盘 grep。
>
> **feat/ctrl 后续（2026-12-24）— M4 音频（Opus + WebAudio）**：
> `virtio_snd.rs` 新增 `PcmTap`（`SndSink` 旁路 ring，2s@48k 上限、溢出丢最旧；`set_params` 记录
> format/channels/rate；支持 U8/S8/S16/U16/S24_3/U24_3/S32/U32/FLOAT，立体声/单声道，线性重采样到
> 48k stereo s16；`VirtioSndCore::set_tap` 在 `write_output` 旁路）并在 `Devices`/`MicroVm`/`VmControl`/
> `VmBackend` 暴露 `snd_tap()`（PCI 与 MMIO 两条构建路径都接上；`[virtio.snd] enabled=true` 即创建）。
> 新 feature `ctrl-opus`（`opus` 0.4 / libopus 0.7.9，CMake 源码编译，musl 静态也通过）：`ctrl/audio.rs`
> `AudioEncoder`（48k stereo，20ms=960 帧一包，96kbps，Audio 应用，complexity 5）；`CtrlSession`：
> `Hello.caps` 含 `CAP_AUDIO`、`AudioBlock.hasAudio=1`（有 tap + `ctrl-opus` 时）、`AudioReq` 懒建编码器
> 并清空陈旧缓冲、`AudioOff` 停止、`pump_audio` 排空 tap → Opus → `Audio`(0x20, `encode_audio_header`
> seq u32 + pts_us u64 + Opus 包)；CLI 会话循环同时 `pump_video`+`pump_audio`；`ctrl-ui.html` 增加
> `Audio: off/on` 按钮（无 `hasAudio` 时禁用）、WebCodecs `AudioDecoder`（`opus` + 手写 OpusHead
> description）→ WebAudio `AudioContext` 播放（`AudioData`→`AudioBuffer`→`AudioBufferSourceNode`，带
> 欠载重同步）；另修复 `Hello` display 条目偏移（7 字节）与开放模式下 UI 未发空 `Auth` 导致 `ctrl=false`
> 的问题（现在总是发 Auth；`/ctrl-ui` 加 `Cache-Control: no-store`）。
> 实测（Ubuntu 26.04 guest，串口 `speaker-test -t sine -f 440` 经 virtio-snd）：`Hello caps=0x1f`
> `CAP_AUDIO=1 hasAudio=1`；WS 收到 199 个 `Audio` 帧（seq 连续、pts 约 20ms 间隔），用 libopus 解码
> 得 3.98s 音频、正弦波 440.0 Hz；真实 Chrome 页面点 `Audio: on` 后 123 包/28KB 经 AudioDecoder 解码
> 并在 AudioContext 调度（state=running，decState=configured）。单测：vmm 457 passed（含 audio tap/
> opus/会话 audio 3+ 测试）、`full-noh264` 30 passed、release 0 warning、Windows cross-check 通过、
> musl 静态 7.4 MB 无 NEEDED。
> 后续（2026-12-24）：音频改为**默认开启**——`ctrl-ui.html` 在首个 Hello 显示 `hasAudio` 且
> `AuthOk` 为 CONTROL 后自动 `enableAudio()`（无需点击），按钮初始/状态显示 `Audio: on`；浏览器
> 自动播放策略下若 `AudioContext` 处于 suspended，则在首次 pointerdown/keydown 时 resume；用户仍可
> 点按钮关掉（`Audio: off` 发 AudioOff）。实测无点击打开页面即 `audioOn=true, dec=configured,
> ctx=running`，guest 播 440Hz 后收到 78 包/14.7KB 并调度播放。
>

> 本文件汇总 easy-hypervisor 当前**尚未完成**的工作，作为后续排期依据。已完成项见各自设计文档
> （`docs/vhost-user-design.md`、`docs/virtio-family-plan.md`、`docs/openvmm-architecture-priority.md`、
> `docs/ch-reuse-plan.md`、`docs/async-rewrite.md`）。
>
> **最新基线（2026-12-22，main `57f7efc`）**：PR #1（Windows/macOS 支持，+5361/−770）已 squash 合并；
> 合并后 `ci`/`kvm-boot` 通过（run `51090268964` / `51090268902`），本地 vmm lib 391 passed、cli 13、config 15、
> fuzz 11；pod smoke kernel/split 均 PASS；benchmark 对比合并前无回归（microvm 1 rep：blk 2661、net 324.8/
> 3-rep 378、pmem 898.6、p9 158.7/3-rep 176.5、vsock 1103、rng 3.2、input 24 µs；q35 seed 2296、blk 2966；
> 4k qd32 7.3 ms；snd e2e md5 一致；virtio-mem `size_mib=64` 生效）。**已知遗留**：PR #1 带入 31 个 release warning
> （合并前 0），需清理。
>
> **Round 17（2026-12-22）— 后续计划**（按优先级，均带验收标准）：
>
> **P0-4 已做（2026-12-22，`58e7077`）— ICH9/PIIX PIRQ 模型重构**：合并后全量 smoke 暴露
> ReactOS/Hurd 回归（BIOS 把 PIRQ 表写进设备 config 0x3c = ISA IRQ 10，而旧模型用静态 GSI 11
> 投递，guest 等错 IRQ）。先做了按固件区分 0x3c 只读的临时修复，随后按 qemu 实现完整模型并删除该 hack：
> - 新增 `pirq.rs`：`ICH9 (slot+intx)%4+4` → PIRQ E-H（slot 0..24）/ A-D（25..31），PIIX3
>   `(slot-1+intx)&3` → A-D；`PirqRegs` 对应 LPC 0x60..0x63 / 0x68..0x6B（复位 0x80 = PIC 路由关闭）。
> - `pci.rs`：桥持有 PIRQ 方案、每槽 INTx 电平与总线 PIRQ/PIC 电平；LPC/PIIX 的 `pirq_regs()`；
>   config 0x3c 恢复普通 R/W（PIRQ 下复位为 0，qemu 语义）；路由寄存器进快照（`EESNAP04`）。
> - `devices.rs`：INTx 电平按 PIRQ 线 OR；ICH9 同时送 APIC 固定 `GSI 16+pirq` 与（按 PIRQx_ROUT
>   使能时）8259 ISA IRQ；PIIX 只走 PIC ISA IRQ（qemu `piix_set_pci_irq`）。设备新增纯电平
>   `intx_level()`，共享线语义正确。
> - `acpi_aml.rs`/`acpi.rs`：`_PIC`/PICF，`PRTP`（LNK[A-H] 链接设备）与 `PRTA`（GSI[A-H]=16+pirq）
>   按 `_PIC` 选择；`IQST`/`IQCR`、LNK/GSI 链接设备、LPC/PIIX 的 `PIRQ`/`P40C` PCI_Config
>   OperationRegion（`PRQA..H` / `PRQ0..3`）。
> - `machine_run.rs`：irqfd 注册改为 ICH9 的 GSI 16+pirq / PIIX 已编程 ISA IRQ。
> 实测：vmm lib 400 + config 15 + cli 13 + fuzz 11；`iasl -d` 两份 DSDT 无错；pod ReactOS
> q35 与 i440fx 均进桌面（97303 px），Hurd 77s 到 `login:`；SeaBIOS 写 LPC/PIIX 路由与设备 0x3c
> 在 trace 中一致（10/10/11/11 ↔ 0x0a/0x0b）。
> 回归：全量 smoke run `51168778689`（artifact `17594900093`，`293fe88`）**23/23 全部 PASS**
> （含 ReactOS、Hurd、Bliss、Dragonfly、AROS、Haiku、Solaris/illumos、microvm 系列）；
> `ci` run `51167806369`、`kvm-boot` run `51167806388` 在 `293fe88` 上均 success；release 0 warning。
>
> **P0 基线收尾（马上做，约 0.5 天）**
> 1. 清理 PR #1 带入的 31 个 release warning（unused var/import、AHCI/HPET/xHCI 未用常量与 `set_timer_cmp_reg`/
>    `max_ports` 等），恢复 `cargo build --release -p easy-hypervisor-cli` **0 warning**。
> 2. dispatch 一次全量 smoke 23/23（确认 Bliss/Hurd/ReactOS 以及 Windows/macOS 相关镜像在合并后仍 PASS），
>    记录 run id 作为新基线。
> 3. 把本次合并回归 benchmark 数据同步到 bench `docs/performance-report.md` Round 17。
> 验收：0 warning；全量 smoke 23/23；`ci`/`kvm-boot` 绿；报告有数字。
>
> **P1 功能/性能缺口（1–2 周）**
> 4. **kernel vhost 可选路径**：`/dev/vhost-net`、`/dev/vhost-vsock`（配置开关 + 缺失自动回退 in-process，guest 可见面
>    不变），与 vhost-user 共用 `QueueBackend` 抽象；pod 无 `/dev/vhost-*` 时做协议层单测 + 在有设备宿主验证；
>    验收：单测 + 有设备环境吞吐对比 + 无设备回退不回归。
> 5. **packed ring 收尾（已完成，见下 Round 18）**：packed 模式下的 EVENT_IDX（driver event 抑制 /
>    device event `off_wrap`）与专用 blk/net/gpu transport 的 packed 协商；单测覆盖 `off_wrap`/wrap、
>    链长推进 used 游标、packed indirect 表；Linux `blk/net/rng` 实测。
>    / 减少完成中断次数或 virtio-net 式 event suppression 对齐 qemu，设目标 ≥2000 MB/s；若不达预期记录证据并停止。
> 7. **pmem/rng/vsock 设备差距**：pmem 898 vs CH/FC 940–953（首访 EPT fault 已确认，试 `MADV_POPULATE_WRITE`/后台
>    预热并记录收益）；rng 3.2 vs CH PCI 6.0（评估 MSI-X/ioeventfd 路径）；vsock 1103–1250 vs FC 1352–1515。
>    验收：3–7 次中位对比，有收益才保留。
>
> **P2 架构重构与可维护性（按需，不阻塞功能）**
> 8. **老 transport 公共层收敛（部分完成）**：`virtio_pci_common.rs` 已有 common-cfg/queue-addr/msix bar/caps/
>    window classify/msi_for/msix_cap 公共层；本轮新增 `MsixState`（table/vectors/enable/function-mask/pending/
>    cap 读写/BAR 读写/raise_queue/raise_config/reset），`virtio_pci_blk`、`virtio_pci_blk_legacy`、
>    `virtio_pci_net`、`virtio_pci_gpu` 与 `VirtioPci<D>` 五处全部改用它，删掉各自重复的 5–10 个字段与
>    手写 `msi_for`/`config_read`/`config_write`/`take_pending_msi`；单测覆盖 cap 读写/enable/function mask/
>    BAR 往返/reset。仍各自保留的：各设备自有 BAR 布局与 legacy/transitional 特例（blk-legacy 的 0x98 cap 链、
>    net 的 transitional/legacy I/O 窗口、gpu 的 BAR4 MSI-X + DISPI/legacy VGA）。
>    **blk 协议合并（完成）**：新增 `virtio_pci_blk_proto.rs` 统一两份 blk 的 feature words/config 字节镜像/
>    driver-features 应用/descriptor 链（含 indirect）/请求执行（IN/OUT/FLUSH/DISCARD/GET_ID，零拷贝读入），
>    `virtio_pci_blk` 与 `virtio_pci_blk_legacy` 不再各自保留 `collect_chain`/`handle_chain`/config 逻辑；
>    两份 transport 仍各自保留 BAR 布局、0x98 cap 链 + PBA 0x800、legacy I/O 窗口与 snapshot 字节格式；
>    验收：workspace 425 tests、release 0 warning、Windows check 通过；kvmdev-async q35+OVMF Linux login=1
>    （`virtio-blk-legacy` 与默认 modern 均验证）。
> 9. **设备 I/O async 收尾（P1-3，blk 完成 future 已接入，见下 Round 18）**：`virtio-blk` io_uring worker
>    在完成批次后 signal `defer::EventSignal`，run-loop reactor 在 `tokio::select!` 中 await 该 future（与
>    wake eventfd/io_uring fd 并列）；剩余 net/gpu 的 future await 按需再做。
>     + cli/daemon 测试。
>
> **P3 长线/环境受限**
> 11. **live migration 脏页日志（已完成）**：`migration.rs` + `Vm::get_dirty_log`（KVM `KVM_GET_DIRTY_LOG`）+ `MEM_LOG_DIRTY_PAGES`；
>     源端 initial full RAM pass → 周期 dirty bitmap 预拷贝（≤1024 页或 20 轮后收尾）→ 停发：pause/等 AP park/最终脏页 →
>     meta-only 快照（`SaveMeta`，零 RAM 字节）→ 目的端 ack 后恢复；目的端 `--migration-listen` 建暂停 VM，收页写入 RAM、
>     `LoadMeta` 恢复 vCPU/irqchip/PIT/时钟/设备状态后 resume。控制命令：run ctrl-sock `{"command":"migrate","endpoint":"unix:/path"}`。
>     实测 kvmdev-async microvm（256MiB）：precopy 65536 页全量 + 终轮 ~45-91 脏页，meta 7516B，downtime 25-30ms；
>     目的端从快照 tick 继续（迁移时 tick=3 → 目的端 7,8,9 继续，无 EHYP_HOT_OK 冷启动标记、无 fault）。
>     **注意**：用 hbker/hb-initrd 这类“跑完就 poweroff”的单次 workload 时迁移后目的端会继续执行到 poweroff（不是失败）；
>     q35+OVMF FileOS 迁移后目的端停在 clocksource watchdog 输出（与既有 snapshot --restore 相同，属 FileOS 镜像快照兼容问题，非迁移独有）。
> 12. **vhost-user/virtio-fs 真实后端 e2e**（需要宿主有 `virtiofsd`/`vhost-device-*`/SPDK 时）：按用户要求不做，保留记录。
> 13. **设备进程隔离扩展到 virtio-blk/net（P5，已完成可选边界）**：`[sandbox] device_process = true`（默认 off）→
>     `ehyp blk-backend`（io_uring 引擎在子进程，SCM_RIGHTS 传磁盘/kick/完成 eventfd/控制页/guest-RAM memfd，
>     MAP_SHARED|MAP_FIXED 同地址映射）与 `ehyp net-backend`（slirp+forwarder+TAP 在子进程，SEQPACKET 传帧）；
>     实测 q35+OVMF login、microvm ping 10.0.2.2 2/2、TAP vun-tap0 ping 10.0.3.1 2/2；**namespace 沙箱（P3-1 P3，需 CAP_SYS_ADMIN）**：长线。
> 14. **文档同步**：`docs/ch-reuse-plan.md`（本轮已加勘误表）、`docs/openvmm-architecture-priority.md`、`docs/async-rewrite.md`
>     的进度/现状按最新提交刷新。
>
> **明确不做**：virtio-gpu 3D（virglrenderer/vhost-user-gpu）、crypto/i2c/gpio/spi/can in-process 核心、
> vhost-user/virtio-fs 真实后端 e2e（按用户要求）。

> **Round 20（2026-12-24）— 统一控制面 IPC（P0）**：`cli/src/ipc.rs` 升级为可多路复用/可取消的 `EHYP-IPC/1`
> （`Frame::{request,reply,error,cancel}`、`Client` 按 id 乱序重排、`serve` 并发 handler + `cancel` 帧 + 64 in-flight 上限）；
> leader 新增本地 `control.sock`（`daemon::serve_local_control`，与 `/api/command` 同 JSON 形状），`supervise`/`run.sock` 新增
> `inspect`，`--multi` 支持 `inspect`。验证：cli 21 tests（新增乱序 id/取消/背压/leader IPC）、workspace 全过、release 0 warning、
> Windows check；kvmdev-async `serve --multi` + unix `control.sock` 实测 launch/list/state/inspect/stop 全通、guest BENCHREADY。
>
> **Round 32（2026-12-27）— issue #2 收尾：BlissOS 2 vCPU rcu_preempt stall 根因（virtio-gpu BAR0 MMIO 陷阱）**：
> - **根因**：ehyp 的 `virtio-gpu`/`virtio-vga` BAR0（8 MiB VGA VRAM）只有显式 `display.ramfb = true`
>   才走 KVM RAM slot，默认是 MMIO 陷阱。Android-x86 6.1 早期启动用 `fbcon` 往 `0xC0000000`
>   画字，每个字形存储都是一次 VM exit（trace 实测 1518 次 `EPT_MISCONFIG` + 1545 次 `kvm_mmio`
>   写全落在 `0xc0000000..0xc0800000`），guest 在 KVM MMIO 模拟器里耗时数十秒到数百秒，跨 CPU
>   协议（`smp_call_function_many_cond` / `text_poke` / RCU）在极端时间失真下失步，表现为
>   `rcu_preempt detected stalls`、AP `mp=3` 且 vIRR 挂 `0xec`/`0xfc` 而宿主睡在
>   `kvm_vcpu_block`。qemu 的 virtio-vga BAR0 本身就是真实 VRAM，所以 qemu `-smp 2` 5/5 正常。
> - **对照证据**（同一 runner + 同一磁盘，`IPI shorthand broadcast: enabled` 出现时间）：
>   MMIO 路径 98–436s（run 52024049400/52029267015），RAM-backed BAR0 2.6–3.3s
>   （run 52035150159/52036233472 等）；BlissOS 2 vCPU 从 ~130–470s 到界面 / 偶发 stall 变成
>   5/5 PASS ~35–40s。
> - **修复**：`machine_pc.rs` 对 `DisplayDevice::VirtioGpu`/`VirtioVga` 默认给 BAR0 建 RAM slot
>   （0xC0000000，8 MiB；另保留 0x80000000 备用窗），`display.ramfb` 仍作为 stdvga 的显式开关
>   （stdvga 的 0xC0000000 slot 曾回归 SeaBIOS 客机与 OpenBSD efifb，维持原 aliased-LFB 路径）。
> - **验证**：BlissOS 2 vCPU 单系统 5/5 PASS（run 52038158962/52038165920/52038172361/
>   52038179059/52038185684，35.9–40.4s，无 rcu/soft-lockup）；全量 45 系统 run 52042521519
>   47/47 全 success（含 `android/blissos` 35.6s PASS）。workspace tests 560 passed、
>   release 0 warning、Windows check 通过、musl 静态构建通过。
> - **清理**：删除 os-compat 的 `ab/*` 诊断分支与 `qemu-ab` 临时 workflow/脚本；BlissOS 清单
>   `vcpus = 2`（bake 驱动同步）。
>
> **Round 31（2026-12-26）— issue #2 收尾：Solaris 11.4 完整安装/登录、solaris smoke、全量 45/45**：
> - **Solaris 11.4 安装到登录**：在重建后的 kvmdev-async pod 中用 `xhci=true` + `stdvga@0:1.0`
>   + AHCI 磁盘运行 `sol-11_4-text-x86.iso`（md5 `20489697e97bdcf14ff0c25de1b4cfda`），安装器经
>   键盘布局（识别 `USB keyboard`）→ Welcome → Local Disks（30 GiB sata）→ GPT 整盘 → System
>   Identity → Network（跳过）→ Time Zone → Locale → Date/Time → Keyboard → Users（root/admin1）
>   → Installation Summary → F2_Install → 99% `generate-sc-profile completed`。安装盘实际写在
>   `work_dir/disk.raw.overlay`（`/tmp/sol2/wd/disk.raw.overlay`，GPT：ESP + zfs 分区），不是传入的
>   `disk.raw`（仍为空稀疏文件）——最初从 `disk.raw` 启动报 `UEFI QEMU HARDDISK ... Not Found`。
>   直接以该 overlay 作磁盘、`controller="ahci"`、`stdvga + ramfb=true`、`xhci=true` 启动，约 95s
>   到 `solaris console login:`，以 root/admin1 登录进入 shell。
> - **solaris smoke**：把安装盘 zstd（1.11 GiB）发布为 GHCR `solaris-install`
>   （sha256 `454184f2...58866`），新增 `systems/illumos/solaris/system.toml`（q35/OVMF、4 vCPU、
>   `x86-64-v3`、ahci、stdvga `ramfb=true`、xhci、ocr marker
>   `solaris console login|console login`、timeout 900），锁定 `assets.lock.json`；早期单跑
>   run 51857021783 PASS（89.3s）。
> - **全量 45/45**：run `51885599946`（os-compat `9aafc5a`）单次矩阵 45/45 全 success（含新增
>   `illumos/solaris`），耗时 ~19 min。此前几次全量失败的根因与修复：
>   - **Tribblix 在 AMD CI runner 上必挂**：guest CPUID.0 vendor 按设计跟随宿主（AMD 宿主上为
>     AuthenticAMD），而闭集 `x86-64-v3` 模型是 Intel Haswell（06-3c-04）；illumos 的 AMD 路径
>     让 init 反复 `fatal signal 9` 重启。pod 上（Intel 宿主）用 `cpu_vendor="AuthenticAMD"`
>     复现同一循环，改回 `GenuineIntel` 后约 4 分钟到 `tribblix console login:`；os-compat 给
>     tribblix 清单固定 `[cpu_features] cpu_vendor = "GenuineIntel"`（`9aafc5a`），单跑 285.7s PASS。
>   - **BlissOS 2 vCPU rcu_preempt stall 偶发**：pod 实测 `vcpus=1` 约 180s 到 Android “Select a
>     Home app”，且无任何 rcu/soft-lockup 日志；清单与 bake 驱动改 `vcpus=1`。
>   - **超时余量**：全量矩阵并行 20 个 runner 时，FreeBSD/OpenBSD/NetBSD/illumos 系在 600s 上限
>     边缘波动（FreeBSD 通过耗时 281-413s、超时一次），Windows 系在 900s 边缘；相应上调为
>     900s / 1200s，Windows 系统一 1200s。
> - 验证：easy-hypervisor `main` = `1ffa24e`（无新代码改动；本轮只有 os-compat manifest/文档）；
>   os-compat `main` = `9aafc5a`：`2316d8e` solaris smoke、`fe8955d` README、`8a1491e`/`bbc6cbd`/
>   `c6b0508` smoke 超时与 BlissOS vCPU、`9aafc5a` tribblix cpu_vendor。
>
> **Round 30（2026-12-25）— issue #2 收尾：OpenIndiana Xorg SIGILL 根因（stdvga 槽位 + RAM-backed BAR0）、BlissOS 截图回归**：
> - **OpenIndiana Xorg SIGILL 根因 1：q35 stdvga 槽位**。qemu `-device VGA` 在 q35 上是 `0:1.0`；
>   illumos 的 devfs 用 PCI 路径生成 `/dev/fb0 -> fbs/text-0 -> devices/pci@0,0/display@1:text-0`。
>   ehyp 的 `Q35Layout` 把 stdvga 放在 `0:2.0`（有 xhci 时 `0:8.0`），已安装盘的 `/dev/fb0`
>   因此指向不存在的 `display@1`，Xorg 日志 `illumosfb: No devices detected`，lightdm 进
>   maintenance。`q35_plan.rs` 改为 q35/OVMF（`!piix3`）下 stdvga 固定 `0:1.0`（与 qemu 一致），
>   SeaBIOS/i440fx 仍走 slot 2 / 溢出槽。实测 `/devices/pci@0,0/display@1` 出现，Xorg 能探测到
>   `illumos_fb 1280x800 32bpp`。
> - **OpenIndiana Xorg SIGILL 根因 2：trapped BAR0 上的 AVX 非临时存储**。BAR0 未 RAM-backed 时
>   每个像素写都是 MMIO exit，KVM 的 MMIO 指令模拟器不解码 32 字节 `vmovntdq`（`c5 fd e7 58 80`），
>   注入 #UD → illumos 映射为 SIGILL，栈顶 `IlFbShadowUpdate+0x125` / 地址 `...3a1b`。guest 探针
>   实测：`vmovntdq` 对 anon 内存 300 次 ×16 进程全 OK，对 `/dev/fb0` 映射必 SIGILL；`movdqu`/
>   普通 `mov` 写 fb 正常；`ramfb=true` 时 Xorg 直达 lightdm 桌面。`machine_pc.rs` 改为 stdvga 始终
>   使用 KVM RAM slot（`PC_FB_PADDR=0xC0000000`，16 MiB）承载 BAR0；`ramfb` 仍保留给 virtio-gpu/
>   macOS。实测 `ramfb=false` 默认配置下 OpenIndiana 约 60s 到 lightdm 登录界面（1280x800，1023514
>   非黑像素）。
> - **BlissOS 截图回归**：`virtio-gpu` 驱动发布 scanout 0 后，`VirtioPciGpu::refresh_vga_display()`
>   仍把 BAR0 里 OVMF 文本控制台残留像素覆盖到共享帧缓冲，Android 已起 `system_server`/`systemui`
>   但 `/api/screen.png` 停在 EFI banner。`GpuCore` 新增 `scanout_published`（SET_SCANOUT with
>   transfer 或 RESOURCE_FLUSH 置位，快照尾部向后兼容），置位后跳过 VRAM 重刷。实测 x86-64-v3
>   2 vCPU 约 2 分钟显示 Android “Select a Home app” 界面；CI run 51809853203 PASS。
> - **全量 smoke 回归与最终方案**：曾尝试让 stdvga 无条件 RAM-backed（`e72607c`/`87e7eb2`），
>   结果 AROS/Haiku/Kolibri/Toaru（SeaBIOS 把 BAR0 写到 0xFD000000）屏幕全黑，OpenBSD（efifb
>   在 0xC0000000）与 MidnightBSD/Tribblix 也回归——0xC0000000 的 RAM slot 与 OpenBSD 的
>   efifb 冲突，0x80000000 备用 slot 还压到低端 RAM。最终保留 `machine_pc.rs` 原单 LFB 映射
>   （`0xFD000000`，SeaBIOS 与 OVMF 都能用），只做两件事：① `q35_plan.rs` 在 q35/OVMF 下把
>   stdvga 放到 `0:1.0`（与 qemu 一致，illumos `/dev/fb0 -> display@1` 可打开）；② OpenIndiana
>   的清单与安装驱动显式 `ramfb = true`（`0xC0000000` 的 RAM-backed BAR0，Xorg 的 AVX
>   `vmovntdq` 不再走 KVM MMIO 模拟；OpenBSD 等其余系统不受影响）。
> - 实测：OpenIndiana `stdvga@0:1.0 + ramfb=true` 60s 到 lightdm；OpenBSD `stdvga@0:1.0` 无
>   ramfb 正常到 X 桌面；`cargo test -p easy-hypervisor-vmm q35_plan` 12 passed。
> - **全量 smoke 收尾**：run 51846532985（ehyp 0423a57 + os-compat 2eef29d）42/44 通过，仅
>   `bsd/midnightbsd`、`bsd/ghostbsd` 因 stdvga 移到 0:1.0 后其 UEFI efifb Xorg 不再绘制 trapped
>   BAR0 而超时；给这两个清单加 `display.ramfb = true`（RAM-backed BAR0）后，单跑
>   51850404465（midnightbsd）与 51850412029（ghostbsd）均 success，实测 MidnightBSD 到 Xfce
>   桌面（1280x800，1023946 非黑像素）。至此 44/44 OS smoke 全部通过。
>
> **Round 29（2026-12-25）— issue #2 续：Solaris xHCI 命令环 CRR、AHCI SRST、XSAVE 布局与 x86-64-v3 基线**：
> - **xHCI CRCR 读回隐藏了 CRR（bit3）**：`xhci.rs` 读 CRCR 用 `& !0xe` 把 bit3 清掉，Solaris 11.4
>   `xhci_command_submit` 在每条命令后轮询 CRCR.CRR 等 5 秒超时 → `xhci_fm_runtime_reset` → 停控制器、
>   写新 CRCR、doorbell 后命令环页里只有 LINK TRB（首 TRB 全 0）→ 每 5 秒死循环重试；第二次 attach
>   没有端点，USB HID 按键无处投递。qemu 的 CRCR 读回同样 `& ~0xe`，在同一 ISO 上也复现了 5 秒
>   重试循环（其菜单能显示但按键不生效）。改为只隐藏写专用位 CA/CS（`& !0x6`），保留 RCS+CRR。
>   实测：第二次 attach 正常处理 Enable Slot/Address Device/Stop Endpoint/Configure Endpoint/HID
>   SET_IDLE，EP3 加载；经 `/api/command key` 输入 `2`、`7`、`ret` 后 Solaris 键盘布局菜单接受输入
>   并进入语言选择页（USB keyboard 路径生效，未引入 PS/2）。
> - **AHCI**：ATAPI 端口对 ATA-only 命令 ABORT 时同时置 `PxIS.TFES`（illumos 走 `ahci_intr_fatal_error`
>   → `SATA_PKT_DEV_ERROR` → `SATA_RETRY` → 改发 0xA1）；按 qemu `handle_reg_h2d_fis` 实现 SRST 状态机
>   （`Port.srst_pending` + `port_soft_reset`），`PxCI` 返回 `pending_ci`，成功才清 slot 位，SRST 清位。
> - **CPUID leaf 0xD**：闭集模型不再透传宿主 leaf 0xD（会泄露 AVX-512/PKRU 子叶与 0xa88 大小），
>   固定输出 XCR0=0x7 布局（0xD/0: 7/0x340/0x340；0xD/1: 0xf/0x340；0xD/2: 0x100/0x240；0xD/3 零），
>   0xD/1 特性字与宿主 capability-AND，并保留原规避：清 XSAVES（bit3，FreeBSD/NetBSD 在固定
>   XCR0=0x7 下会 #UD；首版恢复 0xf 导致 compat 的 bsd/netbsd smoke 在 `root on dk1` 后
>   `softints stuck` panic，已恢复为 0x7）；`raw_xsave` 保留作调试透传。
> - **x86-64-v3 基线补全**：leaf 7 EBX mask 0x3e9 → 0x7e9（补 INVPCID，完整 v3 psABI 基线）；新增
>   `x86_64_v3_baseline_is_complete_on_intel_and_amd_hosts` 单测，在 Intel/AMD 宿主表上断言 v3 必需位
>   齐全、无 TSX/AVX-512、XSAVE 布局自洽；host-independence 测试纳入 `X8664V3`。`cpu = "host"` 保留，
>   但烤盘/兼容矩阵全部改用 `x86-64-v3`（`easy-hypervisor-os-compat` 44 个 system.toml + 14 个 bake/
>   smoke 脚本、`easy-hypervisor-os` 38 个 microvm 清单），约定“v3 模型在任何 v3+ Intel/AMD 宿主上给出
>   同一套完整 v3 基线”。
> - 验证：Linux microvm 探针 guest `cpu=x86-64-v3`：`leaf1 ecx=fffa3203 osxsave=1`、
>   `leaf7 ebx=7e9 avx2=1 invpcid=1 hle=0 rtm=0 avx512f=0`、`leafD0=7/340/340`、`leafD1=f/340`；
>   AVX2/xgetbv 探针 `xgetbv0=7 ymm=16 stream=7`；v3 下 Debian/NetBSD microvm 正常到 login，
>   FreeBSD microvm 枚举到 `AVX2/INVPCID` 并进入内核。`cargo test --workspace` 27+19+466+11+34 全过。
> - **macOS KVM_RUN EFAULT 回归修复**（`ae263c9`）：`a62058d` 统一 virtio-gpu/virtio-vga 时把
>   `with_vga(.., pc_fb_mem, ..)` 误换成 `with_size_mode()`，RAM-backed BAR0 的 `Arc` 在 `build()`
>   返回后释放，而 KVM memslot 3/9 仍指向该 mmap；guest 首次写 VRAM 即 `KVM_RUN: Bad address`，
>   macOS 14/15/26 约 1 秒后 VM 停止并 timeout。恢复 `with_vga_class(.., pc_fb_mem, PC_FB_PADDR,
>   alt, vga_class)`；实测 macOS 14（macos14-slim.raw）无 backend error，DISPI 640x480/1280x800/
>   1920x1080，串口到 `EB|LOG:HANDOFF TO XNU`。
> - 仍待：OpenIndiana Xorg AVX2 SIGILL（leaf 0xD 修正后仍 SIGILL，需查 illumos 内核 XSAVE/XCR0
>   恢复路径）；Solaris 完整安装到桌面回归；os-compat 全量 smoke（v3 清单，macOS/server2025 重跑中）。
>
> **Round 28（2026-12-24）— issue #2（illumos/Solaris ISO 与 qemu 的差异）首轮修复**：
> - **AHCI SATAPI 收到 ATA 专用命令必须 ABORT**：ATAPI 端口此前把 `IDENTIFY DEVICE (0xEC)` 等未知 ATA 命令当 no-op
>   成功返回（0 字节），illumos `sata` 框架对每个端口先发 0xEC，拿到全零 identify → 判成 ATA 盘、word 49
>   LBA=0 → 死循环 `SATA disk device at port 0 does not support LBA`，从不发 0xA1。对照 qemu `ide-cd`：仅
>   SET FEATURES(0xEF)/FLUSH(0xE7/0xEA) 接受，其余 ABORT（status ERR|ABRT）。`identify_packet()` 对齐 qemu
>   `ide_atapi_identify()`（word0=0x85c0、serial/model/firmware、word49/53/63/64-68/71/72/80）。
> - **q35 `virtio-scsi` + `stdvga` 槽位冲突**：`virtio_scsi` 也占用 SLOT_BLK(2)，stdvga 现在与 virtio_blk/NVMe
>   一样移到溢出槽（`virtio_scsi_with_cdrom_and_stdvga_do_not_share_slot_two` 单测）。修复 issue 中
>   `PCI placement conflict at 0:2.0: 'virtio-scsi' and 'stdvga'`。
> - **xHCI PCI config 0x60 = 0x30**（qemu `PCI_XHCI_USBREV`，illumos 读 USB release）。
> - 实测（kvmdev-async，OpenIndiana 2026.10 GUI ISO + OVMF + qemu-xhci + stdvga）：改前卡在 loader
>   `Booting...` 约 2 分钟无进展；改后同样时间已过 `Booting...` 进入内核（串口停在引导阶段，日志显示
>   xHCI 已枚举到 2 个 HID 槽并完成 Configure Endpoint，USBSTS 轮询到 0x8）。OpenIndiana 完整桌面与
>   Solaris 11.4 的其余两个子问题（xHCI panic 清理路径、live ramdisk 占用/慢）仍需后续跟进。
> - **xhci 诊断日志降级**：`xhci.rs` 里 88 处 `tracing::info!`（每次 USBSTS/PORTSC/doorbell/command 读都打）全部改为
>   `tracing::debug!`，默认 info 级别不再产生百万行日志；需要诊断时用 `RUST_LOG=debug`（`EASY_HYPERVISOR_XHCI_TRACE`
>   门控的 trace 不变）。这是 issue 中 OpenIndiana 比 qemu 慢 10–20× 的可疑原因之一。
> - **实测修正（OpenIndiana 2026.10 GUI ISO，kvmdev-async）**：日志降级后 ehyp 与 qemu（同一 ISO、OVMF、
>   q35、4 vCPU/4 GiB，同一 pod）在 2 分钟内**都停在 loader 的 `Booting...`**，串口输出不再增长（qemu 参照也
>   一样），说明先前“ehyp 卡在 Booting...”的判断不能归因于 xHCI/AHCI（guest 尚未进入内核 USB/SATA 初始化），
>   且 qemu 在该 pod 上同样慢（CPU 共享宿主）。后续定位需从 loader / OVMF / 计时器路径入手，而非 xHCI。
> - **未做/待查**：Solaris 11.4 的 xHCI panic（`xhci_free_event_ring` 清理路径）本次未改动 xhci 的 RUN 事件策略
>   （曾尝试去掉 RUN 时的 Port Status Change 事件以匹配 qemu，但会破坏 macOS/Windows 依赖的枚举时序，已回退，
>   需专门研究 illumos attach 失败路径）；OpenIndiana 的 live ramdisk 96% 满/lightdm 失败与 10–20× 慢需先在
>   qemu 参照下复现 loader 阶段耗时后再定。
>
> **Round 27（2026-12-24）— HTTP 控制面 token + per-VM ehctrl 端点 + vm_id 校验 + leader 退出清理**：
> - HTTP 鉴权：`--api-token TOKEN` 或 `EHYP_API_TOKEN`；配置后除 `/healthz` 外所有路径需
>   `Authorization: Bearer <t>` / `X-Ehyp-Token: <t>` / `?token=<t>`（常量时间比较），无/错 token 返回 401；
>   未配置时保持开放，绑定非回环地址时打印警告。本地 `control.sock` 不鉴权（靠文件权限）。
> - per-VM ehctrl：`launch` 的 `ctrl_listen`/启动 flag/`[display] ctrl` 作为配置端口；除启动 `default` VM
>   外，其余 VM 从启动配置继承的固定端口会自动改为一个空闲回环端口（避免多 VM 冲突），token 继承
>   `ctrl_token`/`[display] ctrl_token`；`state`/`list.vms_info` 返回每 VM 的 `ctrl` 地址与 `ctrl_auth`。
> - `vm_id` 校验：`validate_vm_id` 只允许 1..=64 字符 `[A-Za-z0-9._-]`、不得以 `.` 开头（阻止 `../` 路径穿越）；
>   `launch` 失败回滚已写入的 `machine.toml`。
> - leader 优雅退出：`serve` 收到 SIGTERM/SIGINT 时遍历 `MULTI` 逐个 stop + `handle.shutdown()` 并等待子进程退出，
>   清理 `control.sock`（子进程的 `supervise.sock` 随监督循环退出删除）。
> - 单测：`validate_vm_id_rejects_path_traversal_and_bad_chars`、`http_token_gates_api_but_not_healthz`；
>   kvmdev-async 实测：无 token 401、Bearer/`X-Ehyp-Token`/`?token=` 均通过、`/healthz` 200、`launch ../evil`
>   被拒、两个 VM 共享配置端口自动分配 2 个独立 ehctrl 端点且 `/ctrl-ui` 均 200、SIGTERM 后 leader 与 `run`
>   子进程全部退出。
>
> **Round 26（2026-12-24）— 默认隔离模式补齐完整命令面（leader → supervisor → run 透传）**：
> - `dispatch_multi` 把生命周期/列表之外的所有 VM 命令按 `vm_id` 转发到 `supervise.sock`；supervisor 的
>   `match cmd` 增加通配分支，把原始 payload 透传到子进程 `run.sock`（`launch` 仍只在 leader 处理）。
> - 子进程 `run` 的 ctrl socket 用完整 `VmControl` 句柄组调用 `daemon::dispatch`，因此 `screenshot/key/type/
>   click/double/move/pause/resume/snapshot/restore/hotplug/add_disk/hotunplug/remove_disk/balloon/mem/text/
>   vhost_user_status/inspect` 在默认隔离模式下与 `--standalone` 一致；新增 `{"command":"text"}`（VGA 文本缓冲）。
> - `/api/screen.png`、`/api/text` 在隔离模式下也经 `dispatch_multi` 向子进程取（base64 PNG 解码）；`EHYP-IPC/1`
>   `MAX_PAYLOAD` 从 2 MiB 提到 32 MiB（1024x768 截图的 base64 约 4 MiB，4K 约 20 MiB）。
> - 实测（kvmdev-async，q35+stdvga）：默认隔离 `serve --config` 下 `inspect/screenshot/屏幕PNG(200, 3.07 MB,
>   1280x800)/pause/resume/key/type/click/move/balloon/mem/vhost_user_status/snapshot/restore/hotunplug` 全部 ok，
>   未知命令报 `unknown command "bogus"`；`base64_decode_roundtrip` 单测。
>
> **Round 25（2026-12-24）— `serve` 合并 `--fork`/`--multi` 为默认隔离 leader，单进程改为 `--standalone`**：
> - `serve` 默认即 leader + 按 `vm_id` 管理的隔离 `run` 子进程：`--config machine.toml` 作为启动 VM
>   （id `default`，`--vm-id` 可改），不带 `--config` 则空 leader 等待 `{"command":"launch","vm_id":...}`；
>   单 VM 或存在 `default` 时命令可省略 `vm_id`，多 VM 且无 `default` 时 `state` 省略 `vm_id` 返回汇总。
> - `serve --standalone --config ...` 保留原来的进程内单 VM daemon（必须带启动配置，无故障隔离）；
>   `--fork`/`--multi` 变为 deprecated no-op（日志警告）。
> - `launch` 请求新增 `ctrl_listen`/`ctrl_token`（per-VM ehctrl 端点，由子进程 `run` 启动）；
>   `ForkBackend.FORK` 单槽删除，统一走 `MULTI` 表和 `daemon/fork.rs::launch_child`。
> - 启动配置的 VM 在 `<work_dir>/machine.toml` 写出生效配置（只改写默认的 per-VM `[agent] forward`），
>   原配置文件不动；leader 的 `control.sock` 默认在 `<multi_base>/control.sock`（无 config）或启动配置的
>   `work_dir/control.sock`。
> - 同步：`scripts/regress-one.sh` 显式 `serve --standalone`；`whpx-boot.yml` 改测默认隔离模式
>   （启动 `--config` 热重启 + 无 `--config` 的 `launch`/`list`/`state`/`stop`）；`--help`、配置/架构文档。
> - 单测新增 `resolve_vm_defaults_and_ambiguity`（默认目标/歧义/显式 id）；workspace 全过、release 0 warning。
>
> **Round 24（2026-12-24）— 合并 feat/ctrl（ehctrl 云桌面协议）并接入 run/serve/--fork/supervise**：
> - 合并 `origin/feat/ctrl`（`42e236c`，9 commits）到 main：WebSocket `/ctrl` + `/ctrl-ui`、OpenH264 H.264（`ctrl-h264`）、
>   virtio-snd PCM tap + Opus（`ctrl-opus`，默认开启）、`CtrlSession`/`CtrlBackend`/`WsServer`。冲突仅在
>   `crates/easy-hypervisor-cli/src/main.rs`（保留 main 的 `--control-sock`/leader `control.sock` + feat/ctrl 的
>   `--ctrl-listen`/`--ctrl-token` 与 `control.clone()`）；`kvm-boot.yml` 补 `musl-tools nasm`（musl 静态构建编 OpenH264/Opus）。
> - 接线扩到所有入口：`run`、`serve`（in-process）、`serve --fork`、`supervise` 子进程（`run` 支持 `--ctrl-listen`/
>   `--ctrl-token`，以及 `[display] ctrl` / `ctrl_token` 配置；`serve --fork` 把显式参数经 `EHYP_CTRL_LISTEN`/
>   `EHYP_CTRL_TOKEN` 传给子进程）。VNC 保留为兼容回退（`[display] vnc`）；`docs/configuration.md`、`--help`、
>   `docs/ctrl-protocol.md` 同步。
> - 实测（kvmdev-async，q35+OVMF Linux）：`[display] ctrl` 启动 `run` 后 `/ctrl-ui`=200、WS `/ctrl` 101 + `ehctrl.v1`
>   子协议、收到 Hello 帧；`serve --fork` 下子进程同样监听 `/ctrl-ui`=200。
> - 验证：workspace 全过（vmm 464 / cli 22 / config 19 / fuzz 11 / 34）；release 0 warning；Windows check。
>
> **Round 23（2026-12-24）— packed virtio-blk 后端同步（快照/迁移 I/O 收尾）**：
> - 根因：`virtio_pci_blk` 协商 `VIRTIO_F_RING_PACKED` 后只改了自己的 `Queue`，**没有把 packed 布局推给 io_uring worker**；worker
>   私有 Ring 仍是 split，按 split 解析 guest 的 packed ring（avail/used 游标错乱、永不完成）。旧 kernel 或尚未协商 packed
>   的早期启动窗口里 guest 走 split，所以此前只在登录点后或部分场景暴露。
> - 修复：`SetDriverFeatures` 置 packed 位后立即 `set_geometry_to(worker)`/`publish_geom_proc()`；worker 每批把私有 Ring 的
>   packed 游标（avail_idx/wrap、used_idx/wrap）持续同步到共享 `parked_cursors`（及子进程 `BackendCtrl.parked_*`），
>   `prepare_snapshot` 把它们写入 transport 队列供快照；`hold` 检查移到 `ready` 门控之前（早期启动点快照队列尚未 ready 时
>   也能 park，不再超时后丢游标）。
> - 实测 Ubuntu 24.04 q35：早启动点（Linux version 处）快照恢复后 ext4 根盘成功挂载、systemd 启动（仅剩 udev 对
>   `/dev/disk/by-label/BOOT` 的等待超时，与镜像/udev 时序相关）；登录点 live migration 仍为 2 轮 pre-copy、约 52 脏页、
>   meta 12629B、停机 30ms，目的端登录进 shell 输出 `MIGRATED_SHELL_OK`。
>
> **Round 22（2026-12-24）— 快照/迁移后块设备 I/O 修复（Ubuntu q35 实测）**：用 Ubuntu 24.04 minimal cloudimg
> （q35+OVMF，非 FileOS）复现 `--restore`/迁移后客机停在早期启动：根因是 virtio-blk 的异步 io_uring 后端在快照/迁移
> 时没有暂停（quiesce），在途请求 + 已发布未消费的 avail 条目在快照里不一致；且恢复后 worker 以空队列起机、packed
> 游标复位、未确认完成的中断丢失、notify 走 vmexit 时 `align_cursors` 把刚提交的条目跳过。修复：
> - `virtio_blk_worker`：`Shared/{BackendCtrl}` 增加 `hold/parked` + packed 游标；worker 增加 `quiesce(timeout)`/
>   `unquiesce()`（排空在途 CQE + 消费已发布 avail 并写 used，再 park；轮询在 hold 时用短超时避免卡在 poll(-1)）；
>   几何刷新仅在环地址变化时 `align_cursors`；恢复时接受快照里的 packed 游标（`set_packed_cursors`）。
> - `virtio_pci_blk`/`virtio_blk`：实现 `prepare_snapshot`/`resume_after_snapshot`（quiesce + 恢复时推几何/packed 游标/
>   清 acked_seq，快照尾部记录 `restored_unacked`，恢复时补发 MSI-X/INTx，避免丢失 quiesce 期间完成的完成中断）。
> - 实测 Ubuntu 24.04 q35（login 点）：live migration 2 轮 pre-copy、终轮 ~40-90 脏页、meta 12629B、downtime 25ms，
>   目的端输入 `ubuntu/ubuntu` 后回显 `MIGRATED_SHELL_OK`（完整 shell）。早启动点（Linux version 处）快照恢复仍停在
>   md autorun（virtio_blk 探测未完成，待续查），不再停在 clocksource watchdog。
>
> **Round 21（2026-12-24）— live migration（脏页日志 + pre-copy/stop-and-copy）**：`hv::Vm::get_dirty_log` +
> `MEM_LOG_DIRTY_PAGES`；`control.ram_slots` 记录 RAM 槽位；`snapshot` 增 `SaveMeta`/`LoadMeta`（零 RAM 字节）；
> `migration.rs` 实现源端 initial full pass → 周期 dirty-bitmap 预拷贝 → pause/AP park/最终脏页 → meta 快照 → ack；
> 目的端 `--migration-listen` 收页写 RAM + LoadMeta 后 resume，ctrl-sock 增 `migrate` 命令。实测 kvmdev-async microvm：
> 256MiB 全量 65536 页 + 终轮 45~91 页、meta 7516B、downtime 25-30ms，目的端 tick 3→7/8/9 连续且无 EHYP_HOT_OK 冷启动标记。
>
> **Round 19（2026-12-24）— P0 全量 smoke 回归修复 + P1 vhost-user-net/kernel-vhost 收尾**：
> - **全量 smoke 新基线（run `51545380566`，artifact 对应 `7ea82c4`）**：**17 PASS / 6 FAIL**。
>   PASS：microvm-linux / microvm-netbsd / microvm-freebsd、redox、bliss、hurd、haiku、ninefront、
>   kolibri、toaru、aros、sculpt、reactos、solaris、linux-virtio-a/b（此前 9 项失败的
>   microvm-linux/netbsd/freebsd 与 redox 全部恢复）。FAIL：linux / freebsd / netbsd / openbsd /
>   dragonfly / illumos —— 全部是 q35+OVMF 的 FileOS 镜像；GHCR `disk-*` 镜像已重建并加入 guest
>   侧 `evcore` 模块（启动时 detach `virtio-blk` 接管块设备：freebsd 报
>   `UFS: root fs would be forcibly unmounted`，其余 agent 无法连上）。用回归前旧二进制
>   `543ae5e` 在这批新镜像上复测同样失败（freebsd 同样 panic、linux agent=0），确认是镜像侧变化
>   而非 VMM 回归；按用户指示先跳过 illumos。
> - **决定（2026-12-24）**：EVRP/virtio-serial 控制通道切换**暂缓**，继续保留旧 agent 反向链路
>   （`agent_reverse` + `--agent-listen` + `[agent] forward`）；FileOS 的 q35+OVMF `disk-*` 镜像
>   在修复 evcore（detach virtio-blk 导致 freebsd 根盘 panic 等）前**不用于回归测试**。
>   已实测确认 ehyp 的 virtio-serial 可承载 EVRP（`evcore` 在 q35 上 port=1，PING/INFO/EXEC 通过；
>   注意 evcore 把 port 0 当 console 保留、非 console 端口必须占 id 1+，且只配一个 name="fileos"
>   端口时当前 ehyp 会给它 id 0 导致 `no named port opened`）。后续若重启切换需先改 port id 分配
>   并新增 EVRP 客户端。
> - **ioeventfd 宽度按传输区分**（`7ea82c4`）：`Vm::register_ioevent` 增加显式 `len`（2/4）。
>   virtio-mmio QUEUE_NOTIFY 是 4 字节写、modern virtio-pci Queue Notify 是 2 字节写；`d96c288`
>   统一用 u32(len=4) 后 PCI notify ioeventfd 永不命中，q35+OVMF Linux 卡在 userspace 前
>   （仅 `EASY_HYPERVISOR_BLK_SYNC=1` 可启动）。修复后 `q35+OVMF FileOS login=1`。
> - **virtio-gpu 非 VGA 保持纯 virtio-gpu**：BIOS 下 `device="virtio-gpu"` 不再强制 0x0300 +
>   SeaVGABIOS（只在 `virtio-vga`/`vga_compat=true` 时启用）；GHCR `redox` ISO 复测从
>   `VBE mode info request: 406a` 死循环恢复到 `redox login:`。
> - **vhost-user-net 最小帧转发用户态后端**（`scripts/vhost-user-net-demo.py`）：完整 vhost-user
>   握手（GET/SET_FEATURES、SET_MEM_TABLE memfd SCM_RIGHTS、SET_VRING_*）+ split ring 数据面，
>   TX 帧转发到主机 TAP 或内置 10.0.2.2 ARP/ICMP 网关，RX 交付 guest。kvmdev-async 实测
>   （microvm + `[network] backend="vhost-user"` + memfd + 5.0 内核 + 静态 busybox initrd）：
>   内置网关 `ping 10.0.2.2` 2/2 收到 0% loss；`--tap vun-tap0` 模式 guest `ping 10.0.3.1` 2/2
>   收到，验证了双向以太网帧转发。
> - **kernel vhost 可选路径**（`vhost_kernel.rs`）：`/dev/vhost-net`、`/dev/vhost-vsock` 的 ioctl
>   ABI（`VHOST_SET_OWNER/FEATURES/MEM_TABLE/VRING_*`、`VHOST_NET_SET_BACKEND`、
>   `VHOST_VSOCK_SET_GUEST_CID/RUNNING`，ioctl 号按 Linux UAPI 校验）；`[network] backend =
>   "vhost-kernel"`（需 `tap`）与 `[virtio.vsock] backend = "vhost-kernel"` 配置；
>   `KernelVhostNet`/`KernelVhostVsock` 前端（同一 guest 可见设备，`VirtioPci`/`VirtioMmio` 包装）；
>   缺设备/握手失败时记日志并回退 in-process。单测覆盖 ioctl 号、队列编程/feature 交集、
>   失败回退；kvmdev-async（无 `/dev/vhost-*`）实测 `vhost-kernel` 配置启动：日志
>   `vhost-kernel: /dev/vhost-net unavailable; using the in-process virtio-net`，guest ping 10.0.2.2
>   2/2 收到。有 `/dev/vhost-*` 宿主的吞吐对比待环境。

> **Round 18（2026-12-24）— packed ring 收尾 + virtio-blk 完成 future**：
> - **packed ring 修正/收尾**（`virtio_ring.rs`）：
>   - packed 间接表按 virtio 1.2 §2.8.19 解析（`len/16` 个 packed 描述符，顺序读取，无 NEXT 链）。
>   - used 游标按链长推进（`slots`），跨环尾翻转 device wrap（原先只 +1，多描述符链会让 driver 误判）。
>   - packed EVENT_IDX：`should_notify_event_idx` 读 Driver Area 的 `(off_wrap, flags)`（ENABLE/DISABLE/
>     DESC，wrap 不匹配按 qemu `vring_packed_need_event` 减 qsize）；`publish_avail_event` 写 Device Area
>     （`avail_idx | avail_wrap<<15`，flags=DESC）；`indices()` 在 packed 下返回 slot 游标。
>   - 新增 packed 游标存取/异步收集/`post_used_packed` 辅助；单测覆盖链长游标+跨 wrap、EVENT_IDX
>     flags/off_wrap/wrap、packed indirect。
> - **专用 transport packed 协商**：`virtio_blk`(mmio+worker)、`virtio_net`(mmio+pci)、`virtio_gpu`
>   (mmio+pci)、`virtio_pci_blk`(modern, 含 packed `process_q` 与快照游标扩展) 都提供 bit34 并在 driver
>   协商后切 packed；worker `Geom` 带 packed 并保留已激活游标。单测：pci-blk packed 3-desc 请求端到端、
>   net packed 协商。
> - **P1-3 blk 完成 future**：BlkWorker 完成批次后 `EventSignal::signal()`；`MmioVirtio`/`PciDeviceInfo`
>   暴露 `completion_signal()`，run-loop reactor 的 `tokio::select!` 与 wake eventfd/io_uring fd 一起
>   await（`blk_any_signal` 聚合多个 worker），完成即 kick BSP；新增 reactor 信号单测。
> - 验证：`cargo test --workspace --locked --all-targets` 全过（vmm 419 / config 18 / cli 17 / fuzz 11）；
>   release build 0 warning；`cargo check --workspace --target x86_64-pc-windows-gnu` 通过。
> - **pod `kvmdev-async`（有 `/dev/kvm`）实测**：新二进制跑 `/tmp/hb/runner/dev_bench.py --vmm ehyp`
>   （microvm，3 reps，guest 内 `VIRTIO_F_RING_PACKED negotiated` 日志）：blk 2693.5 MB/s、rng 3.2、
>   net 281.5、p9 167.7、pmem 898.6、seed 1408.1，全部 `status=OK`；q35 `virtio-pci-blk` packed
>   实测 2990.7 MB/s（1 rep）。对照：同树关闭 packed（去掉 feature bit34）net 283.2 MB/s，说明
>   net 与旧 `/usr/local/bin/ehyp`（369）的差异来自该基线二进制版本而非 packed；packed 未劣于 split。

> **Round 15（2026-12-23）**：真实 `virtiofsd` 1.13.2 端到端跑通，并修掉 4 个前端协议/传输缺陷：
> - **vhost-user status/reset 按协商 feature 条件化**（`vhost_user.rs`/`virtio_vhost_user.rs`）：
>   `SET_STATUS` payload 由 1 字节改为 8 字节 u64（qemu `vhost_user_set_u64`）；`SET_STATUS` 仅在
>   `PROTOCOL_F_STATUS` 协商时发送，`RESET_DEVICE` 仅在 `PROTOCOL_F_RESET_DEVICE` 协商时发送，
>   不再发送已废弃的 `RESET_OWNER`（virtiofsd 会以 `InvalidMessage` 断连）。
> - **virtio-mmio SHM 寄存器按 QEMU 语义**（`virtio_mmio.rs`）：0x0ac–0x0bc 未实现时 `SHM_LEN` 读回
>   `0xffffffff`（无区域），避免 guest virtiofs 拿到 addr=0/len=0 的 DAX 区并 probe 失败 `-EBUSY`。
> - **virtio-mmio vhost-user 完成唤醒**（`virtio_dev.rs`/`virtio_core.rs`/`devices.rs`/`machine_run.rs`）：
>   reactor 同时监视 PCI 与 mmio 设备的 call eventfd，microvm 下 `ls /mnt/share` 不再挂起。
> - **qcow2 legacy deflate 解压**（`disk.rs`，`disk-qcow2-zstd` 增 `flate2`）：qemu v3 deflate 簇是裸
>   deflate（无 zlib 头），先 raw `DeflateDecoder`，失败回退 `ZlibDecoder`，修复 `android/blissos`。
> - 实测（pod，Linux 7.0.0-56 + 自带 `virtiofs.ko` 的 initrd，microvm + vhost-user-fs）：
>   `VFS-E2E mounted` → `READ_OK: hello-from-host` → `WRITE_OK`，宿主 `/tmp/vfs-share/from-guest.txt`
>   内容 `written-by-guest`；`cargo test --workspace` vmm 404 + config 15 + cli 13 + fuzz 11 全过。
>   真实 e2e 操作方法见 `docs/vhost-user-design.md` 第 9.3 节。
> - **os-compat `android/blissos` 复测 PASS**（91s，1920x1088，`pixels_nonblack=322519`）：用 ehyp
>   `bf5123b`（含 raw-deflate）从干净镜像启动到 Android 桌面。复测中还确认两个 os-compat runner 侧问题
>   （非 ehyp）：pod 的 python 缺 `PIL/numpy` 导致 `mode="screen"` 永远 decode error；缓存镜像被
>   `overlay = false` 的 guest 写入就地改写而第二次启动失败。已回复 os-compat issue #1。
>   `ci` 51240050684 / `kvm-boot` 51240050699 在 `bf5123b` 上 success；`ci` 51244503734 在 `543ae5e` 上
>   success。全量 smoke run `51244920714` 在 `543ae5e` 上 **23/23 PASS**（Bliss 153s、Hurd 168s、
>   ReactOS 79s；artifact 17626850109 等）；os-compat runner 修复见 PR #2。

> **最新基线（2026-12-21）**：全量 smoke `50843992221` **23/23 成功**（artifact `17453858226` 来自 `8e479a3`；
> 含删除 e1000/e1000e、设备缺陷修复与 balloon daemon API；Bliss/Hurd/ReactOS 均 PASS）；`ci`/`kvm-boot`
> 对 `8e479a3` 通过。单元测试 360 lib + 5 balloon/vsock/9p 新增用例（合计 360 lib）+ 9 fuzz + 12 cli + 15 config 全过，0 warning。
>
> **Round 14（2026-12-22，`f6f3487`）**：补齐 split-irqchip 性能实测与文档：
> `dev_bench.py` 新增 `--irqchip kernel|split`（bench 仓库 `2e5d209`）；microvm `irqchip = "split"`
> 3 次中位：serial 0.27 MB/s、blk **2840 MB/s**（kernel 2402–2456）、rng 3.2、net 387–395、pmem 862、
> 9p 177、vsock 991、input 26 µs、seed 1408、hotplug 216 ms；2 vCPU split：serial 0.27、blk 2354、
> rng 3.4、net 413。split 与 kernel 同量级，无需 split 专门修复；`architecture.md` 第 9 节的
> “ioeventfd 不投递”旧错误结论标注为被第 10 节取代；`openvmm-architecture-priority.md` 的异步状态表
> 同步为“主路径已是 run_vp_async_borrowed + 事件驱动 reactor，无 1 ms 兜底踢”。
>
> **Round 13（2026-12-22，`1820951`）**：
> - **CH/FC 重灌并完成四 VMM microvm 矩阵**（microvm，3 次中位）：serial ehyp **0.26 MB/s**（qemu
>   0.16、CH 0.22、FC 0.23）；blk 2402–2456（qemu 2589–3071、CH 2614–3028、FC 2266–2293）；rng
>   ehyp 3.2（qemu 2.3、CH 6.0–6.1 [PCI]、FC 2.6–3.2）；net ehyp **370–400**（qemu 156–169；CH/FC N/A）；
>   pmem 885–903（CH 939–945、FC 940–953；qemu N/A）；9p ehyp **173–175**（qemu 87–88）；vsock ehyp
>   1241–1263（CH 779–844、FC 1352–1515；qemu N/A）；input 延迟 23 µs（qemu 42）；seed 1427–1438
>   （qemu 2421–2579，64 KiB 小请求 qd1 的 worker 往返为主）；cpu 397.7M vs qemu 398.0M/CH 398.7M；
>   membw 单线程 12.5 GB/s（qemu 11.5/CH 11.2/FC 11.8）；冷启动 0.89 s / RSS 130 MiB（qemu 0.92/190、
>   CH 0.92–0.97/138、FC 0.80–0.87/131–133）。
> - **`supervise` 直接 fork `run`**：监督循环/控制 socket/热重启抽到 `supervisor.rs`；`serve --fork`
>   与 `serve --multi` 在 leader 线程里运行监督循环并直接 fork `run`（leader→run，2 个进程，原
>   leader→supervise→run 3 层），独立 `supervise` 子命令共用同一实现。pod 实测：`--fork` 进程树只有
>   serve+run，`state`/`restart`(hot:true)/`stop` 正常；`--multi` launch/state/restart/stop 正常；
>   独立 `supervise` 的崩溃自动重启（kill -9 child 后 2s 内重启为 restarts=1）正常；新增 supervisor
>   控制 socket/state 单测。cli 13 测试、vmm 365 测试全过，release 0 warning。
>
> **Round 12（2026-12-22，`e26f101`）**：补齐剩余非后端 e2e 项：
> - **快照 v3 剩余设备**（`a879ae8`）：AHCI（全局 GHC + 每端口 CLB/FB/CMD/IE/IS/PxCI/IRQ 标志 +
>   MSI/MSI 锁存）、NVMe（CC/CSTS/AQA/ASQ/ACQ/INTMS/队列 SQ/CQ 游标/相位/MSI/AER）、xHCI（USBCMD/
>   USBSTS/CONFIG/CRCR/DCBAAP/portsc/各中断器 ERSTBA/ERDP/事件环生产者游标/intr 调度/HID idle 状态/
>   64 个 slot + EP_IN/slot kind），各配快照往返单测（截断校验）。xHCI 诊断计数器不保存。
> - **virtio-balloon FREE_PAGE_HINT**（`99147e4`）：offer bit3 + 队列 3 + config offset 8 的
>   `free_page_hint_cmd_id`；`request_free_page_hint()` 递增非保留 cmd id 并触发 config 中断；
>   队列 3 上 guest 的 OUT cmd id + IN 空闲块，VMM 对 IN 块做 `MADV_DONTNEED` 并完成 used；
>   daemon `{"command":"balloon","hint":true}`。pod 实测 Linux guest 在 hint 后 1 秒内宿主 RSS
>   112.7→94.5 MiB（-18 MiB）；单测覆盖 feature/config/队列丢弃。
> - **vhost-user-fs DAX 后端页映射**（`0e6c441`）：`SHMEM_MAP` 的 fd 真正映射到 DAX 窗口
>   （页对齐用 `MAP_SHARED|MAP_FIXED` 零拷贝，只读 fd 降级 PROT_READ，非对齐拷贝）；`SHMEM_UNMAP`
>   用匿名 memfd 覆盖恢复零页（或手动清零）。单测验证后端文件页在 guest BAR2 可见、unmap 清零。
> - 构建 warning 清零（`e26f101`）；360+5 lib 单测全过（365 passed）。全量 smoke `50997900436`
>   在 `99147e4` 上 **23/23**；其中 vhost-user-fs DAX 映射与 warning 清理在 `0e6c441`/`e26f101`，
>   由第 3 次 smoke 回归。
>
> **Round 11（2026-12-22，`d08f96a`）**：q35 iommu 补齐并回归验证：`IommuView` 每线程页/范围翻译缓存
> 以单调递增的实例 id（不用指针，避免地址复用别名）+ mapping generation 为键，写入前在 state 锁内
> 重读 generation；q35 iommu blk 5 次中位 **2714 MB/s vs qemu 2709**（原 2382），3/3 次 0 个 guest
> I/O error。ioapic2（GSI>=24）virtio-mmio 完成中断改走 KVM_IRQFD + MSI route（首次 assert 注册并
> `KVM_SET_GSI_ROUTING`，guest 改写 RTE 时刷新；rng 实测 GSI31 addr=0xfee00000 data=0x21），仅用于
> `!split_irqchip`；split 路径保留 `KVM_SIGNAL_MSI`（split+GSI24 用 LAPIC-only irqfd 时 microvm-freebsd
> 在 `vtblk0` probe 处挂起，实测）。收益：每请求少一次 ioctl，吞吐基本持平（ioctl 相对 MMIO exit 很便宜）。
> 全量 smoke `50989389750` 在 `d08f96a` 上 **23/23**，`ci` 绿色。360 lib 单测全过。
>
> **Round 10（2026-12-22，`6d98b09`）**：serial 与 rng 的“microvm 传输层”差距修复（同 pod，`dev_bench.py`）：
> serial microvm 1 MiB **0.20→0.27 MB/s（3.98 s，qemu 0.16/6.43 s；已高于 CH 0.22 与 FC 0.24）**，
> q35 0.19→0.25（qemu 0.14）；rng microvm 16 MiB 3.1→**3.4 MB/s**（qemu 2.0；FC 3.2），
> q35 5.9→**6.2 MB/s**（qemu 4.6）；q35 blk 5 次中位 **2711 vs qemu 2653**、seed **2614 vs 2530**、
> iommu 2382 vs 2791；net microvm 401 vs qemu 170、q35 323 vs 207；p9 172/300；pmem 891；
> cold boot 0.90 s / RSS 130 MiB。根因与改动：1) `MutexFile` 行缓冲 flusher 合并逻辑
> 在无换行字节流上每字节唤醒一次 `write(2)`（256 KiB 内 `serial-flush` 线程烧 ~0.7 s 系统态 CPU），
> 修正后 0.00 s；2) `Devices` 直接持有 `Uart8250`（去掉每字节两层 mutex），`serial_rx` 仅在原子
> pending 标志置位时加锁；3) COM1/COM2 PIO 与 virtio-mmio 窗口在 `handle_exit` 最前分发；
> 4) `drive_irq_lines` 用 `wants_poll/wants_pump_rx/wants_pci_poll` 跳过同步设备的 poll，
> 栈数组替代每 exit 堆分配，balloon/hotplug/input 只在原子标志置位时加锁；5) 7 个诊断环境变量
> 移出 `before_run` 每 exit 闭包；6) `Ring::drain` 单直接描述符快路径（rng 每次 32 B 请求）；
> 7) `VirtioMmio::pump_rx` 不再重复调用 `VirtioDevice::poll`。360 lib 单测全过。
>
> **Round 8（2026-12-22，`0ae3085`）**：`IommuView` 改为每线程 TLS 缓存（页 + 连续范围，键含
> generation 计数器的 Arc 指针与 generation 值，MAP/UNMAP/attach/detach/reset 都会 bump generation
> 从而完整失效），命中路径无锁：q35 iommu blk **2787 MB/s vs qemu 2749**（5 次中位，原 2402），
> 5/5 次 0 个 guest I/O error。缓存只存页对齐且页两端连续的翻译（避免此前子页映射别名 bug 复发）。
> 注：原 pod `kvmdev-async` 因节点 ephemeral-storage 压力被 kubelet 驱逐（610 GiB），已用原 spec
> 重建；新 pod 需重新安装 qemu/工具并重灌基准内核、initrd（CH/FC 二进制不在 PVC 上，本环境只跑
> qemu 对照；microvm/q35 其余项与上轮一致）。
>
> **Round 7（2026-12-22，`943d5a9`）**：定位并修复 q35 每个 1 MiB 请求的额外完成延迟（1.1–2.3 ms）：
> 根因是 virtio-blk worker 对多描述符链**逐描述符**提交 io_uring 请求，Linux 把一个 1 MiB 读拆成
> 5–8 个描述符，因此请求要等 N 个串行 CQE（worker 埋点：多描述符链 1200–2400 µs，单描述符 220 µs）。
> 修复：物理连续描述符合并为单个 Read/Write；非连续多描述符链用单个 `readv/writev`（iovec 固定到
> CQE）。q35 5 次中位：blk **2739 MB/s（qemu 2650）**、seed **2341（qemu 2260）**、iommu **2402
> （qemu 2753，4/4 次 0 error）**；4 MiB blk q35 5247–5458 µs（原 7528–8657），microvm 2904–3381 µs
> （原 3879–4585）。q35 其余设备不变：serial 0.18、rng 6.0、net 316、pmem 913、p9 280、vsock 1350。
> microvm 矩阵：serial 0.20、blk 2393（qemu 2514/CH 3026/FC 2037）、rng 3.1、net 371、pmem 905、
> p9 166、vsock 1249、input lat 24 µs（qemu 27）。
>
> **Round 6（2026-12-22，`f53cbb2`）**：修复 `IommuView` 缓存的有效性 bug：缓存页基址不能
> 用 `pa - off`（Linux 对未对齐的小 DMA 缓冲区——如 1 字节 status 字段——按子页 `virt_start`
> 映射，同一页不同偏移的 `pa - off` 不是页的真实物理基址）；改为缓存 `state.translate(page)`
> 本身且仅在页两端连续时写入。开校验（`EHYP_IOMMU_VERIFY`）6/6 次 0 mismatch、0 个 guest I/O
> error；随后去掉诊断分支。q35 iommu blk 2212→2299–2501 MB/s（5 次中位 2501，qemu 2845–2952），
> 与 q35 普通 blk 同一带宽量级；5/5 次运行 0 I/O error。Round 6 全量 smoke `50943428644`
> **23/23**；ci 50943420540 / kvm-boot 50943420303 绿色。
>
> **Round 5 归因（2026-12-22，`2a30e05`）**：virtio-rng 差距是**传输层差异**而非设备模型：CH 无
> microvm/mmio 机型（其“microvm”数据实为 PCI/MSI-X）；同传输对比 q35 ehyp 6.0 MB/s vs qemu 4.6
> （CH 4.4–6.5），microvm mmio ehyp 3.1 ≈ Firecracker 3.2（同为 virtio-mmio）> qemu 2.3。q35 blk/seed
> 的 ~2–3 ms 固定开销定位为每次 1 MiB 请求在 q35 PCI 路径的延迟（sync 首读 1.97 ms、worker 首读
> 2.85 ms、后续 1 MiB ~1.1–2.3 ms；microvm worker ~0.28 ms；同镜像文件在 microvm 配置下 3.9–4.8 ms），
> 非 seed 设备/磁盘路径。IommuView 缓存两版（页+范围、generation 持锁重读+双重检查）均在 8/8 次
> q35 iommu 运行产生 2–13 个 guest I/O error，已回退；q35 iommu 保持 2296–2510 MB/s、0 error。
>
> **Round 4 验证（2026-12-22）**：全量 smoke `50931405960` **23/23**（含 Bliss/Hurd/ReactOS），
> `ci` 50930280040 / `kvm-boot` 50930280151 对 `a22537a` 绿色；`030dbd7` 的 PCI blk direct-irqfd
> 在 smoke 的 OVMF+q35+kernel/initrd 与真实 Linux 磁盘镜像（`disk-linux.raw`，2 次本地复现）上
> 都无回归、0 I/O error。
>
> **Round 4（2026-12-21，`030dbd7`）**：PCI virtio-blk worker 的完成中断改用专用 KVM IRQFD + MSI
> route（复用 vhost-user direct-irqfd 机制），日志确认 `direct irqfd registered dev=2 q=0 gsi=64
> addr=0xfee00000`。input 基准加入内核时间戳延迟（EVIOCSCLOCKID=CLOCK_MONOTONIC，`lat_us` =
> 读时间 − evdev 事件时间戳）：qemu 12 ev/45 µs，ehyp 9 ev/22 µs。seed/iommu 3/3 次运行 0 个 guest
> I/O error。最终矩阵见 `hypervisor-bench/docs/performance-report.md` Round 4。
>
> **Round 3（2026-12-21，`ac5f2b9`）**：补测 virtio-iommu（q35 blk DMA）、cloud_seed（16 MiB seed 盘读）、
> virtio-balloon（inflate 168 ms / 65536 页、宿主 RSS -32.5 MiB；deflate 45 ms）、hotplug（宿主 attach
> 14 ms，guest /dev/vdb ~0.99 s）、input 延迟（first_us/lat_us 已加入 guest 结果）。修复：iommu worker
> 的 IommuView DMA 翻译（iommu blk 1355→2510 MB/s）、缓存的 generation 竞态（消除 q35 iommu 的间歇
> I/O error / io_uring EINVAL）、blk worker 状态字节 write_u8→write_bytes（linux-virtio-a smoke 失败
> 根因）、vsock 零拷贝收发包（734→1217 MB/s，q35 1382）、rng 64 KiB 熵池、无锁 uart_irq 镜像。smoke
> `50914737769` **23/23**（`aea94eb`）；ci/kvm-boot 绿色。最终矩阵见 `hypervisor-bench/docs/performance-report.md`
> 的 Round 3 表。
>
> **全设备性能优化（2026-12-21，`23e50a6`）**：在同一 pod 上用 `hypervisor-bench` 完成
> 生命周期/冷启动、CPU 单核与 1/2/4/8 核 SMP、内存带宽、8 类设备的 microvm 与 q35 四 VMM 对比，
> 并对差距逐项归因修复：microvm net 逐包 INFO 日志降为 DEBUG（net 128→390 MB/s，2.3x qemu）、
> microvm slirp forwarder 启用、virtio-net 去掉 EVENT_IDX、PCI/q35 virtio-blk 接入 io_uring worker
> （blk 1408→2614 MB/s；q35 blk 1775→2270–2700 MB/s）、每 exit 快路径（envcfg TLS 缓存、HPET/RTC/
> slirp/net/xHCI/PCI 扫描空闲跳过、UART flusher 通知合并、PCI I/O BAR 缓存）、vsock credit 批量 +
> 64 KiB 分片、rng 零拷贝、9p 单队列、pmem IOCTL 修正。最终：CPU 单核 398M ops/s、8 核 3.10G（qemu
> 3.17G、FC 3.05G、CH 2.90G）；membw 单核 10.9 GB/s、4 核 38.5 GB/s；冷启动 0.96 s、RSS 130 MiB；
> 设备项 net 2.3x qemu、9p 1.7x、blk 与 qemu 持平、rng 1.6x、vsock 707 MB/s、pmem 890 MB/s。报告见
> `hypervisor-bench/docs/performance-report.md`。全量 smoke `50876782175` **23/23 成功**（artifact
> `17470782346` 来自 `23e50a6`）。
>
> **设备清理与四 VMM 性能对比（2026-12-21）**：按用户要求彻底删除 e1000/e1000e（`NicDevice` 仅剩
> virtio-net/none；`dev-e1000` feature、`src/e1000/`、相关测试与文档全部移除），保留并增强
> virtio-balloon / virtio-input / virtio-iommu / cloud_seed / hotplug；新增 ehyp daemon `balloon`
> 命令（`{"command":"balloon","pages":N}` 与查询 `actual`）。用 `hypervisor-bench/runner/dev_bench.py`
> 在同一 pod 上对 qemu 10.2 / ehyp / Cloud Hypervisor v55 / Firecracker v1.18 做了 8 类设备
> （serial/blk/rng/net/pmem/9p/vsock/input）实测；结果见 P4 性能基准行。评测中修复的 5 个 ehyp
> 设备缺陷同上。
>
> **microvm 恢复后定时器（已解决）**：快照新增 `KVM_GET_CLOCK`/`KVM_SET_CLOCK` + `KVM_SET_TSC_KHZ`，
> 恢复后 microvm 的 `sleep` tick 正常继续（`ddf36ac`）；`scripts/ci-hot-restart.sh` 已改回标准 `sleep 1`。
> 另已完成 hack 清理：Phase 1 定时器统一（`9076655`）、Phase 2 电平中断去重发（`a804cf8`）、
> Phase 4 异步 poll / HPET 比较器中断 / RTC 可写时间 / XHCI 实验代码删除。
> 另：带 `[sandbox] strict = true`（serve 进程内路径真实启用 Landlock+seccomp）的全量 smoke
> `50754648099` 也 **23/23 成功**（artifact 来自 `dfa65f4`）；`kvm-boot` 常规步骤已加入
> microvm `[sandbox] strict` 启动测试（`ab3c551` 通过：普通与 strict 各 SMOKE PASS）。
> microvm 的 kernel/initrd 已加入 Landlock 只读白名单。
> 已完成的新增项：slirp UDP/DNS/ICMP + 端口转发（`7dd3928`、`8a17c46`）、xHCI CA/Stop（`5958bce`）、
> vhost-user MQ（`95a6b78`）、通用 vhost-user-device（`e2afc7f`）、vhost-user fuzz（`a4d0d2c`）、
> balloon stats + fs xattr（`49a85d5`）、gpu 多 scanout（`f03561f`）、GPA_ADDRESSES（`d8b245e`）、
> DEVICE_STATE（`18c6344`）、in-process virtio-blk MQ（`543934f`）、vhost-user-scsi（`75e34c3`）、
> EVENT_IDX（`1335925`，设备 avail_event + 传输层 used_event）。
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
| R3 | **清理 `timer_tick_us` 与 1ms 兜底踢** | **已完成**（`9076655`）：删除 kernel-irqchip 下的用户态 PIT 注入、1ms GSI0 线程、VMM 写 BDA 0x46C、`timer_tick_us` 周期踢；RTC IRQ8 独立为宿主 RTC 定时线程。字段已从配置模型彻底删除（旧 manifest 必须移除该键，否则解析失败）。ReactOS/Hurd/Bliss/Linux/microvm 实测通过。 | 已完成 |

---


> **Round 16（2026-12-22）**：本轮 1–7 项完成情况：
> - **split 覆盖**（`2516686`）：`scripts/ci-boot-smoke.sh` 增加 `EHYP_SPLIT_IRQCHIP=1` → `irqchip = "split"`，
>   `kvm-boot.yml` 增加 split step；pod 实测 kernel 与 split 两种 smoke 均 PASS（serial_bytes=236）。
> - **virtio-mem 动态 plug/unplug**（`f04c332`）：`{"command":"mem","size_mib":N}` / `{"command":"mem"}`；
>   `VirtioMemCore::request_size` 置 config IRQ，PCI/MMIO transport bump config generation + 中断；
>   每块一个 KVM slot（33+index）以支持非连续 plug；plug 前预触块页消除首访竞争（q35 曾因匿名页按需
>   fault 与 KVM 映射竞争在 guest init 挂起，预触后 2s 启动）；单测 5 个 + fuzz + 快照往返。
>   pod 实测 q35 与 microvm：`MemTotal` 736816→540208→605744 kB（64→128 MiB），daemon `plugged_mib`
>   256→64→128。
> - **virtio-snd in-process 核心**（`33dff1c`，后续 `f545de6` 单线程 pacer）：device id 25，4 队列
>   control/event/TX/RX，config `{0,1,1,0}`，PCM_INFO/SET_PARAMS/PREPARE/RELEASE/START/STOP、TX 写入
>   dummy/file sink、按 period 实时节奏投递 `PCM_PERIOD_ELAPSED`，`[virtio.snd] enabled/sink="dummy"|"file:<path>"/capture`，
>   `dev-virtio-snd` feature，PCI+MMIO 双路径，8 单测 + fuzz + 快照。pod 用自编 7.3.9 的 `soundcore/snd/
>   snd-timer/snd-pcm/virtio_snd.ko` 打进 initrd：q35 与 microvm 均成功加载、`/proc/asound/cards` 出现
>   `virtio-snd`、`/dev/snd/pcmC0D0p`，libasound 播放 24000 帧（96000 字节）写入 sink、md5 与期望一致。
> - **crypto/i2c/gpio/spi/can**：评估后不做 in-process 核心（理由见下 P5 表更新），保留 `VhostUserGeneric`。
> - **seed 64KiB 小请求**（`f545de6`）：worker 增加 qd1 ≤64KiB 连续链的 inline pread/pwrite 快路径；
>   pod 5 次采样中位与旧版持平（ehyp185 ~10.6 ms/1505 MB/s vs 旧版 10.8 ms/1575 MB/s，波动大；
>   qemu q35 2334–2565 MB/s），瓶颈仍是 guest qd1 每请求的 VM-exit/vCPU 往返而非 io_uring 提交；
>   4k qd32 保持 7.0–7.4 ms，blk 64MiB qd1 2377–2492 MB/s。快路径保留（无回归）。
> - **pmem 预热**：`madvise(MADV_WILLNEED)` 实测无收益（880–885 vs 885 MB/s），已回退。
> - **packed ring**（`7fc8083`）：`VIRTIO_F_RING_PACKED`（bit 34）通告与协商、packed 描述符 walker/
>   wrap counter/indirect/used 标记、drain/drain_limited/collect_avail/post_used 路径；rng/9p/vsock/serial/
>   scsi/fs/pmem/mem/snd/iommu 支持。pod 实测 Linux 自动以 packed 驱动 9p/rng/blk/pmem/serial：
>   p9 172.6 MB/s、rng 3.2、blk qd1 2750 MB/s、4k qd32 6.3 ms、pmem 866 MB/s，全部无回归。3 packed 单测。
> - **设备完成 future 化**（`824b0db`）：`defer::EventSignal` 可复用完成 future，`VmContext::host_work_signal()`，
>   `notify_wake()/kick_bsp()` 同时 signal 该 future，reactor `tokio::select!` await wake eventfd /
>   io_uring completion / device completion future（net slirp/forwarder/tap、serial、vsock、snd pacer 等
>   host 生产者统一走 notify_wake）；defer 新增 `event_signal_future_completes_cross_thread_and_is_reusable` 单测，
>   vmm 380 lib 测试全过；pod 实测 net 394 MB/s、serial 0.3、vsock 1198、p9 174、snd e2e md5 一致、input 24µs。
>   另实验了 event-driven PCI poll 门控（host_work 标志）但 net 回归（387→342 MB/s），已按实测回退，
>   保留原 per-exit PCI poll（`VirtioPci::wants_pci_poll` 已限制为 `inner.needs_host_poll()`）。
>
## P5 — 其他 virtio 设备模型缺口（2026-12，评估）

| 设备 | 现状 | 是否需要做 | 备注 |
|---|---|---|---|
| **virtio-snd (id 25)** | **已实现 in-process 核心**（`33dff1c`）：4 队列、PCM 控制/播放、周期事件、dummy/file sink、PCI+MMIO、`[virtio.snd]`、单测+fuzz；pod q35/microvm e2e 通过（7.3.9 模块打进 initrd，libasound 播放 96000 字节与期望 md5 一致） | 已完成 | — |
| virtio-crypto (id 20) | 无 in-process 核心；`VhostUserGeneric` 可挂后端 | **不做**（评估后跳过） | 纯软件实现只多一次 virtqueue 拷贝、无加速收益且扩大攻击面；只有透传宿主加密卡才有意义；pod 无对应硬件 |
| virtio-i2c / gpio / spi | 无核心；`VhostUserGeneric` 可挂后端 | **不做**（评估后跳过） | 面向嵌入式/板级外设直通，pod/云桌面无宿主控制器；需要时用 `VhostUserGeneric` 挂 `vhost-device-*` |
| virtio-can / bluetooth | 无核心；`VhostUserGeneric` 可挂后端 | **不做**（评估后跳过） | 需宿主 SocketCAN/蓝牙控制器，通用云桌面无此场景 |
| virtio-mem | **已完成**（`f04c332`）：核心 + PCI/MMIO + daemon `{"command":"mem","size_mib":N}`/查询 + config IRQ + 每块 KVM slot；q35/microvm 实测 MemTotal 随请求变化 | 已完成 | — |
| virtio-iommu | 核心 + VIOT + MAP/UNMAP 翻译 + IommuView 缓存已做 | 已完成 | — |
| virtio-fs/vsock/9p/serial/rng/scsi/pmem/balloon/input/gpu/net/blk | 全部已实现并有 benchmark/fuzz | — | — |

结论（更新）：virtio-snd 与 virtio-mem 动态 API 均已完成；**crypto/i2c/gpio/spi/can 评估后明确跳过**（无宿主硬件、纯软件无收益、`VhostUserGeneric` 已可挂外部 vhost-user 后端，真有需求再接）。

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

- **状态（部分完成）**：
  - 已确认 BSP/AP 主循环都已是 `vp::run_vp_async_borrowed`（`machine_run.rs:1415`、
    `machine_ap.rs:247`），reactor 是完全 event-driven 的 `tokio::select!`（无 1ms 兜底轮询），
    相关过时注释已清理（`05ece26`）。
  - 设备侧完成通知均为事件驱动：virtio-blk io_uring worker（eventfd + `submit_and_wait`）、
    net_forward/slirp 读线程 `notify_wake`、vhost-user call eventfd（reactor / 直接 irqfd）。
  - **pause/snapshot 的 sleep-spin 已去掉**（`3dd0da8`）：`VmContext::pause_cv` condvar，由
    `resume_vm` 和 `snapshot::request_save/load` 唤醒（20 ms 超时兜底检查 shutdown），AP park 循环同样。
  - 剩余（未做，属大改）：把 `PollToken`/`defer.rs` 接入 `VirtioDevice::notify` 路径，让 VP 循环
    `await` 单个慢设备完成（目前是 `notify_wake` + 下一轮 `drive_irq_lines` 回收）。这不影响功能
    正确性，属性能/结构优化；风险：BSP/AP 分发闭包签名、virtio-blk/net/gpu 多设备状态机都要改，
    需要逐步提交并每步跑 smoke。
- **验收（剩余部分）**：慢设备完成路径为 future await；pause/snapshot 无 sleep-spin；23/23
  smoke 不变。

### P1-4 第 6 项：virtio 设备补缺（建议拆成 4 个子项）

| 子项 | 现状 | 要做什么 | 工作量 |
|---|---|---|---|
| **6a virtio-blk 多队列** | **已完成（全部路径）**：vhost-user `VhostUserBlk::with_memory_queues`（`95a6b78`）；in-process PCI `VirtioPciBlk::new_mq`（`543934f`）；microvm mmio `VirtioBlkMmio::new_mq`（多 ring + `VIRTIO_BLK_F_MQ` + config `num_queues` + 快照），`[storage] queues` 统一接线 | — | 已完成 |
| **6b packed ring / EVENT_IDX** | **均已完成**：EVENT_IDX（`1335925`）virtio-net bit29 + `avail_event` + `used_event` 抑制中断；packed ring（`fbc29a7`/`d77ff7e`）bit34 通告与协商覆盖 blk(mmio/worker/pci)/net/gpu，packed walker 支持链长游标跨 wrap、packed indirect 表、EVENT_IDX off_wrap/flags，pod 实测见 Round 18 | 可选：packed EVENT_IDX 更细粒度完成合并 | 已完成 |
| **6c virtio-gpu 3D / 多 scanout** | **多 scanout 已做**（`MAX_SCANOUTS=4` + `GET_DISPLAY_INFO` 各 rect，`f03561f`）；仍仅 2D，feature 仅 `EDID`，无 `VIRGL`/blob/UUID | 3D 需先评估 virglrenderer 集成或改为 vhost-user-gpu（见 P2-2）；blob/UUID 按需 | 大（3D） |
| **6d virtio-fs 多队列/xattr / balloon stats** | **已完成**（`49a85d5`、`99147e4`）：fs `FUSE_SETXATTR/GETXATTR/LISTXATTR/REMOVEXATTR`；balloon stats 队列 + `STATS_VQ`；`REPORTING`（队列 4）与 `FREE_PAGE_HINT`（队列 3，feature bit3，config cmd id，daemon `balloon hint`）均已实现 | — | 已完成 |

---

## P2 — vhost-user 后续（设计文档中标注的扩展）

### P2-1 通用 `vhost-user-device` 前端（建议优先，一次覆盖多设备）

- **状态：已完成（`e2afc7f`）**：`VhostUserGeneric`（任意 `device_id` / `num_queues` /
  `config_size` / `config_hex` / `features`），配置 `[virtio.vhost-user]`，q35/microvm 均已接线，
  校验（device_id 1..=63、queues 1..=32、config_size ≤4096、memfd/hugetlbfs、socket、hex），
  单测（config 获取、快照）与 fuzz（`fuzz_vhost_user_protocol_and_generic_front_end`）。
  可用于 `vhost-user-snd`（25）、`i2c`（34）、`gpio`（38）、`spi`（45）、`crypto`（20）等。
- **剩余**：真实后端（如 `vhost-device-snd`）端到端 smoke 视环境补充。

### P2-2 现有 vhost-user 设备能力补齐

| 事项 | 现状 | 做什么 | 工作量 |
|---|---|---|---|
| **vhost-user-net MQ** | **已完成**（`95a6b78`）：`with_memory_pairs` 建 `2*pairs+1` 队列，`VIRTIO_NET_F_MQ`，config `max_virtqueue_pairs=pairs`；q35/microvm 均按 `[network] queue_pairs` 接线 | — | 已完成 |
| **vhost-user-blk MQ** | **已完成**（`95a6b78`）：`with_memory_queues`，`VIRTIO_BLK_F_MQ`，config `num_queues`，`[storage] queues` 配置；q35/microvm 接线 | — | 已完成 |
| **vhost-user-fs DAX** | **已完成**（`0e6c441` + Round 15）：`PROTOCOL_F_SHMEM`、`SHMEM_MAP`/`SHMEM_UNMAP` 真映射/撤销 DAX 窗口（零拷贝 `MAP_FIXED` + 只读 fd 降级 + 非对齐拷贝）；真实 `virtiofsd 1.13.2` 端到端跑通（microvm + memfd + virtiofs.ko，`VFS-E2E mounted`/`READ_OK`/`WRITE_OK`，宿主出现 `from-guest.txt`），vfsbench 实测见 `docs/vhost-user-design.md` 顶部（写中位 ~676 MB/s、读 ~1552 MB/s、元数据 ~401 µs） | — | 已完成 |
| **vhost-user-gpu** | **前端已实现**（`VhostUserGpu`，device id 16，controlq+cursorq，`virtio_gpu_config` 含 num_scanouts，`VIRTIO_GPU_F_EDID`，`[display] backend = "vhost-user"` + `socket`，q35/microvm 接线，快照/重连/直接 irqfd/IOTLB）。**未做**：scanout 接回 VNC/截图（需 virglrenderer 后端）、真实 vhost-user-gpu e2e | 视后端环境补 | 前端已完成 |
| **vhost-user-scsi** | **已完成**（`75e34c3`）：`VhostUserScsi`（control + N request queues，`VIRTIO_SCSI_F_MQ`，`virtio_scsi_config`，`[virtio.scsi] backend/socket`）；真实 SPDK 后端 e2e 视环境补 | — | 已完成 |

### P2-3 协议与生命周期收尾

| 事项 | 现状 | 做什么 | 工作量 |
|---|---|---|---|
| **`PROTOCOL_F_DEVICE_STATE`** | **已完成**（`18c6344`）：quiesce 用 `SET_DEVICE_STATE_FD(SAVE)` 读取后端内部状态并随快照保存；恢复时 `SET_DEVICE_STATE_FD(LOAD)` + `CHECK_DEVICE_STATE`；不支持时回退到队列边界语义 | — | 已完成 |
| **`PROTOCOL_F_GPA_ADDRESSES`** | **已完成**（`d8b245e`）：后端协商后 `SET_MEM_TABLE`/`SET_VRING_ADDR` 传 GPA（`userspace_addr = guest_phys_addr`、ring 用 GPA），否则 HVA | — | 已完成 |
| **live migration 脏页日志** | KVM dirty log（`MEM_LOG_DIRTY_PAGES` + `get_dirty_log`）+ pre-copy/stop-and-copy 状态机已实现（`migration.rs`，`--migration-listen` + ctrl-sock `migrate`）；实测 microvm 256MiB：全量 65536 页 + 45-91 终页、meta 7.5KB、停机 25-30ms，目的端 tick 3→9 连续无 fault | vhost-user `SET_LOG_BASE`/`SET_LOG_FD` 在 vhost-user 设备迁移路径未接（当前只迁移 in-process 设备状态）；跨主机传输未做（unix/tcp loopback 已支持） | 已完成 in-process live migration |
| **真实后端 e2e** | **virtiofs done**（`virtiofsd 1.13.2`，Round 15，vfsbench 数字见 `docs/vhost-user-design.md`）；**net 数据面 done**（`scripts/vhost-user-net-demo.py` 最小帧转发后端，TAP 与内置网关两种模式实测，Round 19） | 在 CI/机器有 `vhost-device-*`/SPDK 时补 blk guest smoke | 中（环境依赖） |
| **fuzz 覆盖** | **已完成**（随机字节/截断/超大 payload 的 `recv_msg` + `VirtioPci<VhostUserGeneric>` 随机 MMIO；`tests/device_fuzz.rs`） | 可选：vhost-user-blk/fs 前端的 MMIO fuzz | 已完成（可选扩展） |

### P2-4 kernel vhost 可选路径

- `/dev/vhost-net`、`/dev/vhost-vsock`（后续 `/dev/vhost-scsi`/`vhost-blk`）：与 vhost-user 共用
  `QueueBackend` 抽象，无外部进程、延迟更低；pod/CI 无 `/dev/vhost-*`，应做 feature 开关 +
  自动回退到 in-process，不改变 guest 可见面。工作量：中（2–3 天，环境受限）。
  现状：协议层单测 + 无设备自动回退已实现（`vhost_kernel.rs`，见 Round 19）；有 `/dev/vhost-*`
  宿主上的吞吐对比待环境。

---

## P3 — 其他既有规划文档中的未完成项

### P3-1 OpenVMM 架构借鉴（`docs/openvmm-architecture-priority.md`）

| 优先级 | 事项 | 现状 | 备注 |
|---|---|---|---|
| P0 | 统一控制面 IPC（typed channel / 请求 id / 取消 / 版本） | 多个 ad-hoc unix socket + NDJSON | 未做 |
| P1 | 设备 I/O 真正 async | 见 P1-3 | 未做 |
| P2 | `supervise` 升级为 Worker 模型（热重启 / inspect） | `inspect` 已完成；**热重启已完成**（`0b55094` 快照含 MSR + `--restore`；恢复后按快照连接表发 RST，agent 自动重连） | 仅剩 leader 直接 fork `run` 减少 supervise 层（可选） |
| P3 | `run` 子进程沙箱（namespace/Landlock/cap drop/seccomp） | **已做 Landlock + no_new_privs + seccomp（`[sandbox] strict = true`，`sandbox.rs`）**；pod 无 CAP_SYS_ADMIN，未做 mount/net namespace | namespace 隔离留给宿主 `unshare` 包装 |
| P4 | 状态快照补全 | **已做 v3（多 vCPU/irqchip/设备）**，文档需同步更新 | 文档更新 + 剩余设备（如 vhost-user `DEVICE_STATE`） |
| P5 | 设备进程隔离扩展到 virtio-blk/net | **已完成可选边界**（`[sandbox] device_process = true`）：`ehyp blk-backend` / `ehyp net-backend` 子进程 + SCM_RIGHTS/SEQPACKET + memfd guest RAM；默认仍进程内 | 未做子进程状态并入快照；namespace 沙箱需 CAP_SYS_ADMIN |

### P3-3 异步改写（`docs/async-rewrite.md`）

- Phase 1 已完成；Next phases 的 5 项与 P1-3 完全对应（blk/net/gpu 异步、AP 路径、pause/stop/
  snapshot 走 `vp_yield`、逐步跑 boot matrix）。不再单列。

---

## P4 — 工程/文档杂项

| 事项 | 说明 | 工作量 |
|---|---|---|
| 编译 warning 清理 | **已完成：0 warning**（vmm/config/cli 全部清零；`AsyncFd::new`→`AsyncFd::register`、删除死代码、测试常量 `#[cfg(test)]`、`#[allow(dead_code)]` 保留有意模型字段、cli 去掉 unreachable pub/unused import） | 已完成 |
| 文档同步 | **已完成（2026-12-24）**：`docs/openvmm-architecture-priority.md` 的“快照仅 BSP”已改为快照 v3 多 vCPU/irqchip/设备 + 热重启/`inspect` 已完成；`docs/async-rewrite.md` 更新进度（BSP/AP async + blk 完成 future + pause condvar）；`docs/vhost-user-design.md` 顶部补 V4/V5 证据说明（功能/回归级，吞吐 A/B 未测） | 已完成 |
| 快照 v3 剩余设备 | **已完成**（`a879ae8`）：覆盖 virtio blk/legacy/net/gpu/vhost-user + AHCI + NVMe + xHCI 控制/队列/端口/槽位状态 | 已完成 |
| 设备 fuzz 扩展 | **已完成**：vhost-user 协议/generic/blk/fs/scsi + xHCI + in-process virtio-blk/fs/gpu（`device_fuzz` 10 个测试） | 已完成 |
| 性能基准 | **基线已测（pod，ehyp49，Linux q35 2 vCPU，2 GiB）**：HLT 空闲 guest vCPU 占用 **0.0%**（10s 采样）；virtio-blk in-process PCI（1 队列）：写 256 MiB（fsync）**2.3 GB/s**、读 **5.5 GB/s**；快照保存（含 2 GiB RAM）**1.08 s**、恢复 **1.78 s**。多队列对比（`[storage] queues=4`，同一 Linux guest 单线程 dd）：写 2.3 GB/s、读 5.4 GB/s，与单队列持平（guest 端单线程 dd 是瓶颈，非 VMM 队列）。**设备级四 VMM 对比（2026-12-21，`easydev-org/hypervisor-bench` `runner/dev_bench.py`，同机 qemu 10.2 / ehyp / CH v55 / FC v1.18，Linux 7.3.9 全驱动 bench 内核 + 静态 musl bench guest）**：serial 0.19 MB/s（qemu 0.15、CH 0.21、FC 0.23）；virtio-blk 64 MiB 1 MiB/qd1 读 2717 MB/s（qemu 3021、CH 3060、FC 2300）；rng 16 MiB 3.2 MB/s（qemu 2.2、CH 6.4、FC 3.3）；slirp TCP net 4 MiB 128 MB/s（qemu 176；CH/FC 需自有 TAP，N/A）；virtio-pmem 16 MiB 读 901 MB/s（CH 1008、FC 966；qemu microvm NFIT 与低端 RAM 冲突 N/A）；virtio-9p 16 MiB 读 166 MB/s（qemu 98；CH/FC 无 9p）；virtio-vsock 4 MiB 749 MB/s（CH 909、FC 1550；qemu 需 /dev/vhost-vsock N/A）；virtio-input 事件投递正常（qemu/ehyp 均 OK；CH/FC 无 input）。5 次中位数，原始数据 `hypervisor-bench/results/dev/run-20261221-162318.json`。设备评测同时修复 5 个 ehyp 设备缺陷：virtio-9p 双队列→单队列、microvm slirp forwarder 未启用 + `pump_rx` 不 pump forwarder、virtio-net EVENT_IDX 中断抑制导致 TX timeout、virtio-vsock 缺 CREDIT_UPDATE、virtio-pmem/virtio-mem KVM_SET_USER_MEMORY_REGION ioctl 号错误（0x4020ae03→0x4020ae46）。** | 已完成（四 VMM 设备矩阵）；扩展按需 |

---

## 建议执行顺序（汇总）

1. **P0**：全量 smoke 23/23 + Bliss/Hurd/ReactOS 专项回归（先确认基线）；清理 `timer_tick_us`（已删除字段）。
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

---

## Round 33 — 多架构拆分（AArch64 第一步）进展

目标：把强绑定 x86 的代码提取到 `arch/x86_64` 并通过 arch trait / cfg 与共享层解耦，新增 AArch64 骨架；
保持 x86 零回归。

### 已落地

| 模块 | 内容 |
|---|---|
| `arch/mod.rs` | `Arch` 枚举、`CURRENT`/`CURRENT_KIND`、`arm_types`（AArch64 寄存器 POD）、`current_snapshot` 类型别名 |
| `arch/x86_64/` | `regs.rs`（原 `hv_regs.rs`）、`boot.rs`（PVH/UEFI/long-mode/load_kernel + x86 启动常量）、`platform/`（21 个 PC 平台模型 + `mmio_map`/`mmio_device`/`pio_map` + `acpi_tests`）、`platform_devices.rs`（`Devices.x86: Option<X86Platform>` + x86 PIO/MMIO 分发）、`machine/{pc,create,build,run,ap}.rs`、`snapshot.rs` |
| `arch/aarch64/` | `kvm.rs`（KVM 后端：VGICv3、`KVM_ARM_VCPU_INIT`、ONE_REG、MMIO exit）、`boot.rs`（Image 头解析 + 自写 FDT 生成器）、`regs.rs`、`pl011.rs`（PL011 模型）、`virtio.rs`（virt 机 virtio-mmio 构建）、`machine.rs`（`create_aarch64`：Image+DTB/GICv3/PL011/virtio-mmio）、`snapshot.rs`（ArmRegs+sysregs） |
| `hv.rs` | `VcpuState` 架构无关 + `X86VcpuState` x86 子 trait；`x86_state()`；`Vm::set_arm_irq_line`/`init_gic`；`ArchKind`/`ARM_*` 常量 |
| `hv_kvm.rs` | 共享 exit 转译 + `hv_kvm/x86.rs`；按 `target_arch` 重导出 |
| 共享层 | `machine_run.rs` 的 x86 BSP 初始化抽到 `setup_x86_bsp`（`arch/x86_64/machine/run.rs`）；`machine_ap.rs` 的 AP 初始化抽到 `setup_x86_ap`（`ap.rs`）；`snapshot.rs` 的 `VcpuStateSnap` 按架构分文件；`device_io.rs` 的 PIO/MMIO 分发按 `cfg(target_arch)` 委派；`lib.rs` 保留历史模块路径的 `pub use` 兼容 |

### 验证证据

```
cargo test --workspace --locked --all-targets
  28 + 19 + 477 + 11 + 34 passed，0 failed（新增 PL011 2 个单测）
cargo build --release -p easy-hypervisor-cli --locked   → 0 warning
cargo check --target aarch64-unknown-linux-gnu -p easy-hypervisor-vmm --no-default-features \
  --features "<除 ctrl-h264/ctrl-opus 外的完整 feature 集>"   → 0 errors
```

x86 os-compat 全量 smoke（`ehyp_ref=feat/aarch64`）：
- run **52091820369**（`0419511`，45 系统 + ehyp/plan 前置 job）：**47 success / 0 failure**。
- 历史 run：52081454723（`f7f847c`）46 success + 1 偶发失败（windows-tiny11，重跑 success；main 基线 success）；
  52072876276（`2ab38c3`）45 success + 2 偶发失败（midnightbsd/windows-tiny11core，重跑均 success；main 基线均 success）。

### 仍待（AArch64 真正启动 guest）

- `create_aarch64` 尚未在真机/arm64 KVM 上跑过（CI 无 arm64 KVM runner）；需要 arm64 Linux Image + initramfs 做端到端验证。
- 其余受 feature 开关控制的 x86 设备模型（`virtio_pci_*`、`xhci`、`ahci`、`nvme`、`vga`）仍位于共享目录，按需再迁。

---

## Round 34 — AArch64 TCG 性能基准（与 QEMU 对照）

环境：x86_64 宿主（8 核，load ≈ 30，数字取多次最优值），QEMU 10.2.1 `qemu-system-aarch64 -M virt -cpu cortex-a57`
（系统模式 TCG，x86→aarch64 交叉翻译），`ehyp` 的 AArch64 TCG 解释器（`cargo test --release
-p easy-hypervisor-vmm --test tcg_bench -- --ignored --nocapture`，宿主原生执行）。

| 负载 | QEMU TCG | ehyp TCG | 差距 |
|---|---:|---:|---:|
| 整数循环 `add/subs/b.ne`（3 insn/iter） | **~1000 MIPS**（201M insn / 200 ms） | **~125 MIPS** | ~8× |
| load/store 循环 | 同上量级 | ~105 MIPS | ~9× |
| NOP 循环 | 同上量级 | ~125 MIPS | ~8× |
| LDP/STP 循环 | 同上量级 | ~88 MIPS | ~11× |

（`qemu-aarch64` 用户态外层模拟会把 ehyp 自身也拖慢，故端到端比较不能用它；上表用宿主原生
`tcg_bench` 与宿主原生 `qemu-system-aarch64` 直接比较。）

差距来源 = QEMU 的 TB（翻译块）+ 宿主代码生成（TCG x86-64 后端，含 guest 寄存器分配、
直接块链接、内联 TLB 快路径）；我们目前是逐指令 decode + if-else 分派的纯解释器（本轮已加：
直接宿主指针取指、内联 RAM 快路径、`DecodeBitMasks` 表、平坦 sysreg 数组、单 vCPU 时钟快路径，
把纯解释器从 ~95 MIPS 提到 ~125 MIPS）。要做 TB/宿主 JIT 才能进入 500–1000+ MIPS 区间。

---

## Round 35 — x86-64 JIT（TB + 内联软 TLB）

实现（全部自研，未引入 QEMU 代码）：
- `tcg/jit.rs`：x86-64 编码器（mov/add/sub/and/or/xor/cmp/test/jcc/jmp/imul/div/idiv/shift/setcc/
  cmovcc/bt/bswap/movsx/movzx…）、`JitCtx`、`Tb`（mmap RX 代码页，Drop 时 munmap）与
  `Aarch64`/`TlbEntry` 字段偏移（`#[repr(C)]` + `offset_of!`）。
- `tcg/trans.rs`：A64 基本块翻译器。覆盖整数核心：MOVZ/MOVN/MOVK、ADD/SUB（imm/reg，含 SP）、
  AND/ORR/EOR/ANDS（imm/reg）、SBFM/BFM/UBFM、EXTR、ADR/ADRP、LDR/STR（imm9/unsigned/reg/literal）、
  LDP/STP（单次 TLB 查找）、B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ/BR/BLR/RET、CSEL/CSINC/CSINV/CSNEG、
  CCMP/CCMN、ADC/SBC、UDIV/SDIV、LSLV/LSRV/ASRV/RORV、CLZ/REV/REV16、MADD/MSUB/SMADDL/UMADDL、
  NOP/barrier；其余（FP/SIMD、系统寄存器、异常、原子、排他、WFI/ERET）回退解释器。
- 内存访问内联 TLB 快路径（vpn/gen/asid/perm 四步检查 → 直接宿主指针读写），miss/MMIO/跨页/
  MMU-off 非 RAM 一律 `EXIT_INTERP` 交解释器同 PC 执行（原指令不重复执行，预算器把已执行指令
  数写回 `JitCtx`）；写命中 code_map 页面立即退出，解释器写代码页时清 TB 缓存（自修改代码安全）。
- 预算：块内逐指令倒计数，耗尽走 `EXIT_BATCH`；条件分支：ARM 条件直接 `jcc`，回跳到块首
  标签；紧凑循环整块内运行。
- `run_tcg` 接入 dispatcher（`EH_NO_JIT` / `Aarch64::set_jit_enabled` 可强制解释器做差分测试）。

性能（x86_64 宿主，`tcg_bench --ignored`，测 3 次）：

| 负载 | 解释器（前） | x86-64 JIT（后） | QEMU 10.2.1（同机） |
|---|---:|---:|---:|
| int-loop | ~125 MIPS | **~690 MIPS** | ~750–1000 MIPS |
| ldst-loop | ~105 MIPS | **~740 MIPS** | 同量级 |
| nop-loop | ~125 MIPS | **~1100 MIPS** | 同量级 |
| ldp-stp-loop | ~88 MIPS | **~610 MIPS** | 同量级 |

正确性：新增 `tests/jit_check.rs` 差分测试（JIT vs 纯解释器逐寄存器/sp/pc/stop 比对，
int-loop、ldp/stp、ldr/str、ALU、内存寻址变体、分支、乘除移位等全部一致），workspace 测试全过。

---

## Round 36 — macOS (arm64) 上跑 arm64 VM（Linux / Windows on Arm）差距评估

盘点（2026-12-27，`feat/aarch64` @ `438114a`）：

1. **编译不了 darwin**：`[target.'cfg(unix)'.dependencies]` 下无条件依赖 `kvm-ioctls`/`kvm-bindings`/
   `vmm-sys-util`/`io-uring`（Linux-only），`cargo check --target x86_64-apple-darwin -p easy-hypervisor-vmm`
   直接挂在 `kvm-ioctls → vmm_sys_util::ioctl/eventfd`；且 macOS 无 `memfd_create`/`eventfd`/`folly` 等。
   需要按 `target_os = "linux"` 拆依赖，macOS 用 `mmap(MAP_ANON)` + `kqueue`/pipe 替代 eventfd。
2. **没有 HVF 后端**：`hv.rs` 的 `Hypervisor`/`Vm`/`Vcpu` trait 已中性化（与 WHPX 同一缝），但只有
   KVM/WHPX/EasyOS/TCG，`HypervisorKind` 无 `Hvf`；需要新写 `hyv_hvf`（`hv_vm_create`/`hv_vcpu_create`、
   `hv_vm_map`、`hv_vcpu_run`、`hv_vcpu_get/set_reg`），以及 AArch64 的 GIC/计时器（HVF 不提供 vGIC，
   需用户态 GICv3 或复用 TCG 的 `gic.rs` 模拟，并在 exit 时注入 IRQ）。
3. **AArch64 machine 只覆盖了最小路径**：目前 `virt` 只有「直接 Image 启动 + FDT + GIC + PL011 + virtio-mmio
   blk/net/rng/gpu」。Windows on Arm 需要 **UEFI 固件（EDK2 ArmVirtQemu / AAVMF）+ ACPI + virtio-pci/PCIe
   ECAM + GICv3 ITS/MSI + SBSA UART**，Linux 若要 UEFI 盘引导/Cloud-init 也要 ACPI+UEFI。
   当前 `pci: None`、`ecam_base: 0`、无 ACPI 表、无 SMBIOS、无 pflash、无 RTC（PL031）、无 UEFI 加载路径。
4. **设备补齐**：virtio-mmio 仅 4 个（blk/net/rng/gpu），缺 virtio-input/console/balloon/scsi/9p/fs/vsock；
   显示/输入路径 `display_fb: None`、无 xHCI USB HID（Windows on Arm 需 xHCI + HID 键盘/鼠标）。
5. **TCG 的 AArch64 宿主后端**：JIT 目前只有 x86-64 emitter（`jit.rs`+`trans.rs`），arm64 宿主上
   继续走解释器（~125 MIPS）；macOS arm64 上若无 HVF 支持（旧机型/GitHub runner）需补 AArch64 emitter
   或线程化解释器。arm64 有 HVF 时走 HVF，不需要 TCG。
6. **构建/CI**：没有 `aarch64-apple-darwin` 的 CI job，`openh264/opus` 第三方 C 依赖在 macOS 交叉
   check 也会挡路（默认 feature 含 ctrl-h264/ctrl-opus）。

优先级建议（按“能跑起来”排序）：
- P0：`cfg(target_os = "linux")` 依赖拆分 + macOS eventfd/guest-ram 替代，让 `aarch64-apple-darwin` 能 `cargo check`/构建；
- P0：`hv_hvf.rs`（AArch64 HVF 后端：虚拟机/内存槽/4 vCPU/exit 映射到已有 `hv` trait）；
- P1：用户态 GICv3 + timer 注入（HVF 的 `hv_vcpu_set_vtimer_mask`/`hv_vcpus_exit` 等），先跑通现有 `virt` + Linux Image；
- P1：AArch64 `virt` 补 PL031 RTC、virtio-pci（ECAM）、ACPI 生成 + EDK2 UEFI 启动（`KernelFormat::Uefi`）；
- P2：Windows on Arm：SBSA UART、GICv3 ITS/MSI、xHCI HID、virtio-input/gpu 接线、SMBIOS；
- P2：可选 arm64 TCG emitter（无 HVF 时兜底）。

### Round 36 补充 — “为什么 Windows 能编而 macOS 不能编？加 macOS 编译难吗？”

盘点（`cargo check --target aarch64-apple-darwin -p easy-hypervisor-vmm --no-default-features`）：

- **Windows 能编的原因**：`[target.'cfg(windows)'.dependencies]` 没有 `kvm-ioctls`/`vmm-sys-util`/
  `io-uring`；且 `sys.rs` 已为 Windows 做了整套抽象（`EventFd` = Win32 event、`wait_event_timeout`、
  `write_event`、`dup_raw` 等），`hv_kvm` 被 `#[cfg(unix)]` 排除，`hv_whpx` 替代。也就是说 Windows 走的是
  “**Linux-only 代码全部在 `cfg(windows)`/`cfg(not(unix))` 分支外**”的路线，并不是 `hv` 抽象层本身把
  KVM/Linux 解耦了——`hv_kvm.rs` 和 `arch/aarch64/kvm.rs` 只是用 `cfg(unix)` 圈住，**Linux 专属符号（eventfd/
  memfd_create/io_uring/SIGUSR1/CPU_SET）仍散落在 35 个 src 文件里**，`cfg(unix)` = Linux 的假设从未改过。
- **macOS 上真正的硬伤**：`Cargo.toml` 的 `[target.'cfg(unix)'.dependencies]` 把 `kvm-ioctls`/`kvm-bindings`/
  `vmm-sys-util`/`io-uring` 挂在所有 Unix 上，macOS 一条 `cargo check` 就挂在依赖编译（不是我们的代码）；
  拆掉依赖后，还有 244 处 `#[cfg(unix)]` 需要按 `target_os = "linux"` 重新审视（eventfd/vmm_sys_util::eventfd、
  memfd_create、MADV_DONTFORK、MAP_POPULATE、cpu_set_t、EHWPOISON、SIGUSR1、io_uring 的 `SYS_io_uring_*`），
  以及 `sys.rs` 目前只有 `cfg(unix)`（=Linux eventfd）和 `cfg(windows)` 两个实现，需要加 macOS（kqueue/pipe）分支。
- **结论**：“加一个 macOS 上编译”**不困难，但也不是一行 cfg**：把依赖从 `cfg(unix)` 收紧为 `cfg(target_os="linux")`、
  给 `sys.rs` 补 macOS `EventFd`/wake 实现、把这 ~10 类 Linux 原语包进平台层（或 `cfg(target_os="linux")`），
  是 1~2 天量级的机械工作；之后 `aarch64-apple-darwin` 就能编、能跑 TCG（解释器）或接 HVF。

---

## Round 37 — 三 OS（Linux/Windows/macOS）× 双端模拟（x86_64/aarch64）路线图

> 目标：`ehyp` 同一份代码在 Linux / Windows / macOS 上都能编译运行；guest ISA 可选 x86_64 或
> aarch64，宿主 ISA 可选 x86_64 或 aarch64；每个 (guest, host) 组合都能选一个可用后端（KVM / WHPX /
> HVF / TCG），且设备模型、控制面、快照逻辑只写一份。
>
> **目标调整（2026-12-27）**：**不把 aarch64 macOS VM 作为目标**（目前 arm macOS 的 guest/HVF 生态
> 不成熟，Apple Silicon 上内核/驱动支持有限）。arm64 guest 的主目标改为 **Windows on Arm 11 LTSC**
> （在 x86_64 宿主 KVM / aarch64 宿主 KVM 上用 TCG 或 KVM 跑）。macOS 上仍把三 OS 编译支持（P0）做完
> （Linux/Windows/macOS 都可编），macOS 跑 x86_64 guest 走 HVF-x86 保留为可选，不做 HVF-arm。

### 组合矩阵（调整后）

| guest \ host | x86_64 Linux | x86_64 Windows | x86_64 macOS(Intel) | aarch64 Linux | aarch64 Windows | aarch64 macOS(AS) |
|---|---|---|---|---|---|---|
| **x86_64** | KVM（已有） | WHPX（已有） | HVF-x86（可选） | TCG-x86（新增，兜底） | TCG-x86（新增，兜底） | TCG-x86（兜底，可选） |
| **aarch64** | TCG-arm（已有 x86-64 JIT；P1 开放 CLI） | TCG-arm（同上） | TCG-arm（同上） | KVM（已有，待真机验证） | TCG-arm（同上）+ KVM 待 arm64 Windows 内核空 | TCG-arm（兜底，不主推） |

> 注：qemu 也是同一思路（TCG 前端语义一份 + 每宿主一个后端），所以“宿主 ISA”只影响 emitter 和
> 平台原语，不影响 guest 语义与设备模型。aarch64 Windows 宿主目前 n/a（KVM 不存在，先用 TCG 兜底）。

### 依赖关系

```
P0 平台层（三 OS 可编译）
  ├──► P1 TCG 解耦 guest/host（x86_64 宿主开放 arm64 guest）
  │       └──► P2 AArch64 机器补全（UEFI/ACPI/PCIe/ITS）──► P3 Windows on Arm 11 LTSC
  ├──► P4 x86_64 guest TCG（可选兜底）
  └──► P5 arm64 宿主 TCG emitter（可选兜底；arm64 Linux 无 KVM 时）
（HVF: 仅保留 HVF-x86 可选；HVF-arm 不做）
```

### HVF-x86 后端（P1 可选后端）【2026-12-28 已实现，CI 验证中】
- `easy-hypervisor-config`：`HypervisorKind::Hvf`（serde `hvf`），macOS x86_64 宿主可选；
  `Hypervisor::wants_xapic()` 让 HVF 把 guest 限制在 xAPIC 模式（CPUID 清 x2APIC 位，LAPIC 页
  0xFEE00000 作为未映射 MMIO 陷入用户态）。
- 新文件 `crates/easy-hypervisor-vmm/src/arch/x86_64/platform/lapic.rs`：纯用户态 xAPIC 模型
  （ID/VER/TPR/PPR/LDR/DFR/SVR/ISR/TMR/IRR/ESR/ICR + INIT/SIPI IPI + LVT 定时器 one-shot/periodic
  + APICBASE 状态序列化），带 5 个单元测试（任意宿主可跑）。
- 新文件 `crates/easy-hypervisor-vmm/src/arch/x86_64/mmio_decode.rs`：共享 x86-64 MMIO 指令解码器
  （MOV/MOVZX/MOVSX/MOV imm/ALU RMW/REP MOVS）+ ALU 结果/标志 + 部分寄存器合并，7 个单元测试。
- 新文件 `crates/easy-hypervisor-vmm/src/hv_hvf.rs`（`cfg(all(target_os="macos", target_arch="x86_64"))`）：
  `HvfHv`/`HvfVm`/`HvfVcpu` 实现 `Hypervisor`/`Vm`/`Vcpu`/`X86VcpuState`：
  `hv_vm_create`/`hv_vm_map`/`hv_vcpu_create`（在 vCPU 所属线程懒创建，带 owner-thread 校验）/
  `hv_vcpu_run_until`/`hv_vcpu_read/write_register`/`hv_vmx_vcpu_read/write_vmcs`（段、CR0/3/4、EFER、
  GDTR/IDTR、entry/exit controls、PDPTE）、`hv_vcpu_read/write_fpstate`、native MSR + MSR 退出回退、
  CPUID 退出（闭集模型表）、CR 访问退出（CR0/2/3/4/8/CLTS）、EPT violation MMIO 解码与模拟、
  PIO/REP INS/OUTS、kvm-clock MSR（pvclock 页）、HLT/MWAIT 停车 + IRQ-window exiting、
  APIC 页 MMIO 分发到用户态 LAPIC、IPI（fixed/NMI/INIT/SIPI）、MSI → LAPIC IRR + `hv_vcpu_interrupt`
  唤醒、用户态 LAPIC 定时器线程、快照/恢复状态（regs/sregs/fpu/lapic/xsave/xcr0/msr/mp_state/clock）。
- 新 CI `.github/workflows/hv-hvf-boot.yml`（macos-26-intel）：构建 `ehyp`，跑 base（serial+userspace）、
  SMP（2 vCPU）、virtio-blk、snapshot+跨进程 restore 四个 smoke；辅助脚本 `scripts/hvf-smoke.sh`、
  `scripts/hvf-snapshot.sh`。
- 验证：`cargo check --target x86_64-apple-darwin` 与 `aarch64-apple-darwin`（vmm 全特性，CLI 到
  vmm 依赖）通过；Linux `cargo test --workspace --locked --all-targets` 491+28+19+11+1+34 全过；
  release 构建 warning 数 6（与基线一致）。

### P0 — 平台原语与依赖（让三 OS 都能编译）【2026-12-27 已完成第一版】
- 已完成（提交见 git log）：`Cargo.toml` KVM/io_uring/vmm-sys-util 依赖收紧到 `target_os = "linux"`；
  `sys.rs` 新增 macOS `EventFd`（pipe）、`fill_random`（arc4random_buf）、`event_from_raw`/`EFD_NONBLOCK`；
  `hv_kvm`/`arch::aarch64::kvm`/vhost-kernel/vhost-user/io_uring/virtio_fs/9p/TPM/disk fallocate/landlock/
  seccomp/CLI 全部按 `target_os = "linux"` 门控，非 Linux 走 fallback（同步 blk、无 vhost、无 memfd）。
  验证：`cargo check --target aarch64-apple-darwin` 与 `x86_64-apple-darwin`（`--no-default-features
  --features "<除 ctrl-h264/ctrl-opus 外全部>"`）通过、`x86_64-pc-windows-gnu` 通过、Linux workspace
  测试全过（477 passed）。剩余：macOS 上 TCG 的端到端启动测试（CI）、ctrl-h264/opus C 依赖的 macOS 构建。
- `Cargo.toml`：`kvm-ioctls`/`kvm-bindings`/`vmm-sys-util`/`io-uring` 从 `cfg(unix)` 收紧为
  `cfg(target_os = "linux")`；`hv_kvm.rs`/`arch/aarch64/kvm.rs` 的 KVM 模块对应改 cfg；
- `sys.rs` 增加 `cfg(target_os = "macos")` 实现：`EventFd`（pipe）、`fill_random`（arc4random_buf）、
  `event_from_raw` 等；`disk.rs` 的 `O_DIRECT`/`fallocate`、`ipc_fd.rs` 的 `SOCK_CLOEXEC`、vhost-user
  memfd、`io_uring` worker 等按平台分支；
- 清掉散落的 Linux 原语（`SYS_memfd_create`→`mmap(MAP_ANON)`、`io_uring` 走同步/线程路径、
  `SIGUSR1` 唤醒等）；
- CLI 里 `cfg(unix)` 的 Linux syscall（landlock/seccomp/fork）加 macOS 分支；
- 验证：`cargo check --target {x86_64,aarch64}-apple-darwin`、`{x86_64,aarch64}-unknown-linux-gnu`、
  `x86_64-pc-windows-gnu` 全绿，加 macos-arm64 CI job（编译 + TCG 启动 Linux Image）。

### P1 — TCG 解耦 guest/host，x86_64 宿主开放 arm64 guest【2026-12-27 基本完成，剩 JIT 内核启动 bug】
- 已完成：`arch/aarch64/{machine,virtio,snapshot}.rs` 在所有宿主编译；`open_hypervisor(Tcg)` 全平台开放；
  `MicroVm::create` 在 `machine=virt` 或 `arch=aarch64` 时构造 arm virt 机；`device_io`/`devices`/
  `machine_run` 里 arm PL011、GIC 中断、Image 启动、PSCI vcpu_init 改为运行时判断（不再 `cfg(target_arch)`）；
  x86_64 宿主 `ehyp run --config` 用 x86-64 JIT 跑 arm64 裸机 bench5（201M insn）实测 **~650 MIPS**（超出
  QEMU 同机 746–835 MIPS 的 ~80%，通过 `BENCH-DONE` 正常退出）。
- 修复的 JIT 边界 bug（由新增的 `tests/jit_step_diff.rs` 指令级差分 + 真内核 Image 发现）：
  `LSLV/LSRV/ASRV/RORV` 移位量错误（用了被右移的值）、`BFM` 合并逻辑、pair 用 `opc==2` 判 64-bit 写反
  （LDP 32/64 与 LDPSW 的 scale/sign 搞混）、`do_ldst` 把 64-bit `opc==2` 当 PRFM、`LDRSB/LDRSH` 32-bit
  条件写错、`EXIT_INTERP` 未回滚预算计数导致解释器多算一条指令、MRS/MSR 被 NOP 掩码误匹配。
  差分：`jit_check` 全过；`jit_step_diff` 对真实内核 Image 跑 **200,000,000 条指令逐 512 条对比完全一致**。
- **2026-12-27 后续（已修复）**：x86_64 宿主 `ehyp run --config` 启动真实 arm64 Linux（Ubuntu Image+initrd）
  停在 `Ignoring spurious kernel translation fault`，根因两个：
  1. `MSUB` 语义搞成 `Ra - Rn*Rm` 的顺序错 + 32-bit W-form 未截断，导致 kernel 的 32 位取模
     `msub w1,w1,w4,w2` 算出负数索引、查表加载越界页（`ldrh [x5, x1, lsl #1]`），触发 FC=5
     翻译 fault，内核把它当 spurious fault 循环。修复后差分测试加入 msub/msub2 用例；
  2. `flush_tlb_impl`/`update_asid` 里 `clear_tbs()` 把 TB 缓存每次 TLBI 全清，内核上下文切换/页表更新
     后要重新翻译 6000+ 个块，吞吐掉到 1/50。TB 不缓存翻译结果（每次内存访问内联重查 TLB），
     TLBI 只需清 TLB → 不再清 TB。
  结果：JIT 路径启动 Ubuntu 7.0.0-48 arm64 Image + initrd 完整解包 initramfs 并走到与解释器/QEMU 相同的
  `VFS: Unable to mount root fs` panic（该云镜像 initrd 需要 root= 盘）；裸机 bench5 仍 ~600–660 MIPS。
- **2026-12-27 继续**：加 virtio-blk 根盘（`u.raw`，root=/dev/vda1/2）+ DTB `interrupt-parent`/`phandle`
  修复（此前 Linux 报 `IRQ index 0 not found`，virtio-mmio 中断拿不到），并新增随机指令差分 fuzz
  （`tests/jit_fuzz.rs`）。fuzz 又发现/修复 4 类 JIT vs 解释器差异：ADCSBC 的 SBC 借位语义；`adds/add`
  S=1 时 Rn=SP 应读 XZR（解释器错用了 SP）；EXTR lsb=0 应返回 Rm（JIT 返回了 Rn）及 64-bit EXTR 公式错；
  32-bit bitfield/EXTR 的非法编码未拒绝；条件分支 B.NV 语义（应等于 AL）。
  8 个 fuzz 种子（每个 ~7500 条数据指令）全部一致；workspace 测试全过；bench5 仍 ~630 MIPS。
- **2026-12-27（第二轮 fuzz/修复，已完成）**：
  - 期间我一度把 `adds x0, sp, #16` 的 Rn=31 改成 XZR（错误，ARM ARM：add/sub 的 Rn=31 始终是 SP，
    与 S 无关），这是一次回归，已改回，并加 `cmp-sp` 单测固定；
  - 把 `jit_fuzz` 扩展到 load/store（所有寄存器指向 RAM、比对 pstate+RAM）后抓到：**pre/post-index
    加载且 Rt==Rn 时，写回用的是刚加载进 Rt 的新值而不是原基址**（ARM 规定写回优先）。修复：
    `emit_ldst_imm9` 在加载前把写回基址算进 RDI，加载完成后写 RDI；
  - 另外修掉 JIT 块未保存/恢复 callee-saved r14（指令计数寄存器），在宿主回调场景会破坏调用者 r14
    （表现为偶发 host SIGSEGV）；`jit_fuzz_all`（随机全 class 60000 条）全部一致。
  - 验证：JIT 下 arm64 Ubuntu initrd 完整走到 systemd initrd（`Detected architecture arm64` /
    `Running in initrd`，与解释器同一位置 293 行日志，无 panic）；workspace 测试全过；bench5 ~630 MIPS。
- **剩余**：无根盘时 initrd 停在 `systemd-tmpfiles-setup-dev`（需要 root= 盘才能 switch root；解释器
  行为相同，属 rootfs/驱动支持范围）；加根盘（`u.raw` + `root=/dev/vda1`）后 JIT 下 arm64 Ubuntu
  initrd 走到 systemd initrd 启动（`Detected architecture arm64` / `Running in initrd`），并进入
  systemd 服务启动（与解释器一致）。P2 进行中。

### P2 — AArch64 UEFI/ACPI/PCIe/ITS【进行中】
- 已完成（本轮）：`arch/aarch64/acpi.rs` —— 手写 ACPI 6.3 表：FADT(rev6 HW-reduced, ARM_BOOT_ARCH
  = PSCI)、MADT(GICC/GICD/GICR, GICv2/GICv3 可切)、GTDT(PPI 27/30)、IORT(零节点)、SPCR(PL011
  @0x09000000, GIC 33)、DSDT(PL011 + 每个 virtio-mmio 的 LNRO0005 设备 + _CRS 内存/中断描述符)、
  XSDT、RSDP(rev2)，全部校验和验证（单测 `acpi::tests`）；放在 RAM 顶部保留区（DT
  `/reserved-memory` 声明），启动日志 `arm ACPI tables loaded rsdp=0xbfe00000 tables=1432`；
  DT-boot arm64 Linux 回归不受影响（仍到 `/init` + systemd）。
- 本轮继续（UEFI 初步）：
  - `firmware` 配置在 `virt` 机放开（`kernel` 或 `firmware` 二选一）；新增 `MicroVm::create_aarch64_uefi`：
    读 AAVMF CODE/VARS，映射两个 64 MiB pflash bank（CODE @0、VARS @0x0400_0000）到 TCG bus（`PFlash`
    状态机，CFI 命令集），`KernelFormat::Uefi`，BSP 从 EL1h PC=0 启动，x0=DTB；
  - DT 增加 `/flash@0`（单节点 reg 列两个 bank，同 qemu）+ `/fw-cfg@9020000`；TCG 新增 qemu fw-cfg
    MMIO 设备（data 0x00、selector 0x08 BE16、DMA 0x10..0x18；提供 RAM_SIZE / MAX_CPUS / NB_CPUS）；
  - 新 Vm trait 钩子 `map_arm_pflash` / `arm_fwcfg`（TCG 实现）。
- 现状/阻塞：AAVMF 启动后约 2200 条指令就启用 MMU（TTBR0=0x47fff000，128 MiB 默认值而非 DT 的
  1024 MiB），随后在 0x18e54 取指 translation fault（level 0），进入向量 0x5200 再次 fault 循环；
  AAVMF 早期 PrePI 阶段未从我们的 DT 取得内存大小（qemu 的 DT 同结构但 AAVMF 在 qemu 下正常，
  差异待查：可能缺 `platform-bus`/`v2m`/`pl031`/`pmu` 节点或 fw_cfg 的 DMA/文件项，或 DTB 布局细节）。
  **2026-12-28（继续 5）arm PCIe 设备补齐（xHCI / virtio-gpu-pci / virtio-net-pci）+ SMBIOS + `_CCA`**:
  - `arch/aarch64/machine.rs`：arm PCI 桥新增 0:3.0 xHCI（HID 键盘/平板，`input.xhci`）、0:4.0 virtio-gpu-pci
    （`[display]`，class 0x0380 UEFI GOP / 0x0300 vga_compat）、0:5.0 virtio-net-pci（`[network]`，
    现代 0x1041 形态 `set_modern_only`，无 I/O BAR）；`hid_queue`/`display_fb` 接入 `Devices`；
  - `acpi.rs`：DSDT `PCI0` 增加 `_CCA=1`（arm64 `CONFIG_ACPI_CCA_REQUIRED=y` 下缺失会导致
    `dma_set_mask` 返回 -EIO：`virtio-pci: Failed to enable 64-bit or 32-bit DMA`、`xhci_hcd: can't setup: -5`）；
    IORT PCI root complex revision=1、MemoryAddressLimit=64（Linux `rc_dma_get_range` 需要）；
  - fw_cfg 增加 SMBIOS：`etc/smbios/smbios-tables` + `etc/smbios/smbios-anchor`（Linux 打印
    `DMI: EASY-HYPERVISOR Easy Hypervisor Virtual Machine/Easy Hypervisor`）；
  - 修复 virtio-gpu 固件卡死：`process_control` 在设备重置后 `num==0` 时直接丢弃 notify，EDK2
    `VirtioFlush` 永远轮询 `Used.Idx` → 改为 `ready` 判定（`qsize()` 已有 QUEUE_MAX 回退）；
  - 实测（`uefi11.toml`：xHCI；`uefi12.toml`：display；`uefi10.toml`：display+network+xhci）：
    Linux 枚举 `00:02.0 [1af4:1042]` blk、`00:03.0 [1b36:000d]` xHCI（`QEMU USB Keyboard` / `QEMU USB Tablet`
    绑定成功）、`00:04.0 [1af4:1050]` virtio-gpu、`00:05.0 [1af4:1041]` virtio-net，均 `Run /init` + systemd initrd；
    `cargo test --workspace --locked --all-targets` 全过。
  **2026-12-28（继续 4）UEFI+ACPI+PCIe+GICv3+ITS 全线打通**:
  - 根因：EDK2 ArmGicDxe 用 `ID_AA64PFR0_EL1.GIC`（bits 27:24）判断是否支持 GIC 系统寄存器接口，
    为 0 时走 GICv2 MMIO 驱动（写 ICDIPTR/ICC*，GICv3 下无效，定时器永不触发，固件事件循环空转）。
    修正 `id_reg`：`arm_gic=v3` 时该字段返回 1；补 `ICC_SRE_EL2`（S3_4_C12_C9_5，读返回 SRE|DFB|DIB）；
    并按配置 vCPU 数 `Gic::set_ncpu`（`GICR_TYPER.LAST` 在最后一个 redistributor，EDK2 靠它终止扫描）。
  - MADT GICR 条目字段修正：2 字节保留 + 8 字节 base + 4 字节 length（之前 base 偏移错位，length=0 导致
    Linux `GICv3: Couldn't map GICR region`）；IORT 节点头修正为 16 字节（Type/Length/Revision/Identifier/
    MappingCount/MappingOffset），PCI root complex 56 字节、ID mapping 偏移 36。
  - DT：`platform-bus@c000000` ranges 改为 4 cells（16 字节），`pcie@10000000` interrupt-map 改为 10-cell
    格式（4 PCI + phandle + 5 GIC cells，与 qemu 一致），dtc 无警告。
  - 实测（`ehyp run --config uefi7.toml`，UEFI+ACPI+PCIe+arm_gic=v3，u.raw 原 grub）：
    AAVMF 进入 BDS → grub → Linux：`ACPI: IORT/XSDT/MCFG`、`CPU features: detected: GICv3 CPU interface`、
    `GICv3: 96 SPIs implemented`、`GICv3: CPU0: found redistributor 0 region 0:0x080a0000`、
    `ITS@0x8080000: allocated 8192`、`GICv3: using LPI property table`、`fsl-mc MSI: ITS@0x8080000 domain
    created`、`pci 0000:00:02.0: [1af4:1042]`、`virtio_blk virtio0: [vda] 7340032 512-byte logical blocks`、
    `[27.16] Run /init as init process`、`systemd[1]: Detected architecture arm64 / Running in initrd`。
  - 全量测试 `cargo test --workspace --locked --all-targets` 全过（480+...）；release 0 warning。
  **2026-12-28（继续 3）GICv3 + ITS（DT 启动路径验证通过）**:
  - `tcg/gic.rs`：GICv3 distributor 寄存器映射（GICD_CTLR ARE_NS/EnableG1、TYPER ITLinesNumber=3/
    IDbits-1=6/LPIS、IROUTER 0x6000、PIDR2=0x3b）、per-CPU redistributor（RD_base + SGI_base：
    GICR_CTLR/WAKER/TYPER（affinity 在 bits[63:32]，PLPIS/LAST）、PROPBASER/PENDBASER、SETLPIR/CLRLPIR）、
    ITS（GITS_CTLR QUIESCENT/ENABLE、TYPER ITT_ENTRY_SIZE=15/IDBITS=23/DEVBITS=15、CBASER/CWRITER/
    CREADR、BASER0 报 DEVICE 表）、ITS 命令解析（MAPD/MAPC/MAPTI/MOVI/DISCARD/SYNC/INV）、ICC_*_EL1
    系统寄存器（SRE/CTLR/PMR/BPR1/IGRPEN1/IAR1/EOIR1/DIR/SGI1R）与 LPI 投递；
  - `tcg/bus.rs`：`map_gic_v3`（dist 0x8000000 64K、redist 0x80a0000 stride 0x20000、ITS 0x8080000
    128K）优先路由；`tcg/cpu/mod.rs` 拦截 ICC_* 系统寄存器（修复 ICC_IAR1 编码为 S3_0_C12_C12_0）；
  - `hv.rs`/`devices.rs`/`tcg/machine.rs`：新增 `signal_msi_dev(devid, addr, data)`，PCI 设备按
    requester id（bus<<8|dev<<3|fn）经 ITS MAPTI 翻译为 LPI；`TcgVm::init_gic(its)` 设置 v3 模式；
    `config.arm_gic = "v3"` 选择 GICv3（默认 TCG 仍 v2）；
  - `boot.rs`：GICv3 DT 节点（#address-cells/#size-cells=2、#redistributor-regions=1、its@8080000
    msi-controller、pcie msi-map）；修正 `pcie@10000000` 的 `bus-range` 重复属性（dtc/EDK2 FdtLib 报错）
    与 `reg`/`ranges` cell 编码；
  - `acpi.rs`：MADT 增加 GICR(type 0xE)/ITS(type 0xF)；IORT 在 GICv3 下生成 ITS group + PCI root
    complex（ID mapping 0..0x10000 → ITS）；
  - 实测（`ehyp run --config diskv3.toml`，DT 启动 arm64 Linux + arm_gic=v3 + pci=true）：
    `GICv3: 96 SPIs implemented`、`GICv3: CPU0: found redistributor 0 region 0:0x080a0000`、
    `ITS@0x8080000: allocated 8192 ...`、`GICv3: using LPI property table`、`GICv3: CPU0: using allocated
    LPI pending table`、`fsl-mc MSI: its@8080000 domain created`、`pci-host-generic 4010000000.pcie:
    PCI host bridge to bus 0000:00`、`virtio_blk virtio0: [vda]`、`Run /init`、`systemd[1]: Detected
    architecture arm64 / Running in initrd`（278 行，28s）。
  - 未完成：UEFI(AAVMF)+GICv3 路径仍停在固件早期（banner 后无输出，GICv3 探测后固件循环在
    `0x478e5b04..` 等 FDT/ACPI 解析路径，待查）；WoA（P3）需 GICv3+ITS 固件路径与 xHCI/USB、
    virtio-gpu/net、SMBIOS 等设备，尚无 Windows 11 Arm64 安装镜像。
  **2026-12-28（继续 2）PCIe + GICv2m 完成，UEFI+ACPI 到 systemd initrd**:
  - `arch/aarch64/pcie.rs`：AArch64 PCIe 主机桥 MMIO 分发（ECAM @0x40_1000_0000 256 MiB + 设备 BAR），
    复用通用 `pci::PciBridge`/virtio-pci 设备模型；`device_io.rs` 运行时接入。
  - ACPI：新增 `MCFG` 表（ECAM 0x4010000000, bus 0..0xff）、`MADT` GIC MSI frame(0xD)（GICv2m @0x8020000,
    SPI 64..127）、DSDT `Device (PCI0)`（PNP0A08/PNP0A03, `_CBA`=ECAM 基址, `_CRS` 含 WordBusNumber/
    DWordMemory 32-bit/ QWordMemory 64-bit/ WordIO, `_PRT` 128 项）+ 4 个 Link 设备 `L000..L003`
    （PNP0C0F, GIC SPI 35..38）；修复 DSDT `Scope(\_SB_)` 编码（多写了 0x2E DualNamePrefix 导致整个
    DSDT 解析错位，现在 Linux 正确识别 PCI0/links/BA）。
  - TCG：GICv2m `setspi-ns` 写（base+0x40）→ `Gic::pulse_spi`；`TcgVm::signal_msi` 脉冲 SPI；
    `Gic::cpu_read` IAR 对 SPI 无条件清 pending（MSI 脉冲无 level 线）；arm `pci = true` 配置放开并
    构造 `PciBridge`（0:2.0 modern virtio-pci blk，INTx→SPI 37）；arm PCI INTx 投递（`self.x86.is_none()`
    路径）在 `Devices::drive_irq_lines`；`device_io` 对 arm guest 不调用 x86 MMIO 路径（修复 panic）。
  - DT：新增 `pcie@10000000` 节点（兼容 `pci-host-ecam-generic`、ranges、interrupt-map-mask/map 到
    GIC SPI 3..6）。
  - 实测（`ehyp run --config uefi6.toml`，qemu 同配置 u.raw 的 grub 无 acpi=off）:
    `ACPI: MCFG table detected, 1 entries`；`GICv2m: range[mem 0x08020000-0x08020fff], SPI[64:127]`；
    `ACPI: PCI: Interrupt link L000..L003 configured`；`PCI host bridge to bus 0000:00`；
    `pci 0000:00:02.0: [1af4:1042] type 00 class 0x010000`；`BAR 0 [mem 0x10000000-0x10003fff]: assigned`；
    `virtio-pci 0000:00:02.0: enabling device`；`virtio_blk virtio0: [vda] 7340032 512-byte logical blocks`；
    `[27.12] Run /init as init process`；`systemd[1]: Detected architecture arm64 / Running in initrd`
    （352 行日志，ACPI+PCIe 全程 27s 到 init）。
  - 回归：DT-boot arm64 Linux（diskb.toml）仍到 `Run /init` + systemd initrd（263 行）；
    `cargo test --workspace --locked --all-targets` 全过（479 + ...）；release 0 warning。
  **2026-12-28（继续）**:
  - 修复 fw_cfg 字节序：qemu fw_cfg MMIO selector 是大端（guest 写 0x1900 实为 key 0x0019），数据寄存器
    按小端组装；修正后 AAVMF 读到 FILE_DIR / RAM_SIZE / ACPI 文件；
  - 实现 AArch64 ACPI table-loader（`acpi::build_loader`）通过 fw_cfg 文件 `etc/acpi/tables`、
    `etc/table-loader`、`etc/acpi/rsdp` 交给固件（新 Vm 钩子 `arm_fwcfg_files`）；RSDP rev2 补 v1 校验和；
  - FADT 偏移按 ACPI 6.3 修正（36 FACS、40 DSDT、46 SCI_INT、112 FLAGS、129 ARM_BOOT_ARCH=PSCI|HVC、
    140 X_DSDT）；SPCR GAS 改 8 字节地址（Linux 解析为 `pl011,mmio32,0x9000000`）；
  - 验证：`ehyp run --config uefi3.toml` 下 Linux 解析 `ACPI: RSDP 0x7f0d7018` / XSDT / FACP v06 / DSDT /
    GTDT / IORT / SPCR，`ACPI: Interpreter enabled`、`ACPI: Using GIC`，grub 参数 `root=LABEL=cloudimg-rootfs`，
    解包 initramfs（`Freeing initrd memory: 89228K`）后继续走 `/init` + systemd initrd（ACPI on 时 TCG 较慢，
    420s 到 Freeing initrd；加 `acpi=off` 27s 到 Run /init）。
  **2026-12-27 突破**：AAVMF 启动路径已完全跑通到 UEFI BDS：
  1. 根因修正：AAVMF PrePi 从 **RAM 基址 (0x4000_0000)** 固定位置读 DTB（不是 x0 指向的任意位置），把
     UEFI 路径的 DTB 改放到 `0x4000_0000` 后 PrePi 正确解析 `/memory` 并建立页表，顺利过 MMU；
  2. pflash CFI 补齐 qemu `pflash_cfi01` 语义：`write-to-buffer` 序列 `0xE8 -> 0x1F -> 数据字 -> 0xD0`、
     16-bit lane 命令字（0x00E800E8 等）、`0x50` clear-status 后 status 仍为 `0x80` (ready)、数据阶段
     读返回 `0x80`；此前 AAVMF 写变量报 `Could not create variable: Device Error` 并卡在 0x70 轮询；
  3. 结果：`ehyp run --config uefi3.toml`（x86_64 宿主 TCG + AAVMF + 64MiB CODE/VARS pflash + u.raw
     磁盘）打印 `UEFI firmware (version 2025.11-3ubuntu7.4 ...)`，进入 BDS：`BdsDxe: loading Boot0003
     "UEFI Misc Device" ...` / `BdsDxe: starting Boot0003 ...`，并开始通过 virtio-blk 读盘（BLK REQ
     sector 0x800/0x840/0x74fa0...）；变量存储在 pflash write-to-buffer 写成功。
  - 现状：BDS 已开始加载磁盘上的 EFI 应用（`EFI/ubuntu/shimaa64.efi` 等），TCG 下加载较慢（qemu 对照
    在同一配置下能走 shim/grub 启动 Linux 内核）；下一步待其加载完成验证 UEFI 启动 arm64 Linux 到用户态。
  本轮补充（已提交）：DT 已补齐 qemu virt 的 `platform-bus@c000000`、`v2m@8020000`（GICv2 MSI frame）、
  `pl031@9010000`、`pmu`、`aliases` 节点；排查确认 0x18e54 fault 不是 RAM 大小问题（AAVMF PrePi 固定
  用 128 MiB 建初始页表，属正常行为），而是 PrePi 在 0x47fff000 处的页表只被 memset 清零、没有写入
  任何映射项（`EH_WR_TRACE=0x47f00000,0x47ffffff` 下仅 2 次清零写），因此开启 MMU 后第一条取指即
  fault。下一步需要对照 AAVMF 的 PrePi/Relocate 流程找出页表填充被跳过或写到别处的原因（怀疑
  `Relocate` 后地址/入口约定或需要把 DTB 放在固件期望的位置，qemu 默认 DTB 在 RAM 末尾附近）。
  修好后继续 PCIe ECAM/virtio-pci/MCFG/_PRT 与 GICv3 ITS/MSI。

### P3/P4/P5 — 未开始

### P2 — AArch64 机器补全（UEFI / ACPI / PCIe / ITS）— 为 WoA 做准备
- `virt` 补 PL031 RTC、`KernelFormat::Uefi`（EDK2 ArmVirtQemu/AAVMF LNG/LTSC 固件 + pflash vars）、
  ACPI 表生成（GTDT/MADT/IORT/MCFG 等）、SMBIOS；
- PCIe ECAM + virtio-pci（复用 x86 侧 `pci.rs`/virtio-pci 公共层）+ **GICv3 ITS/MSI**；
- SBSA UART、更多 virtio-mmio：input/console/balloon/scsi/9p/fs/vsock；xHCI USB HID 显示/输入接线
  （`display_fb`、键盘只走 xHCI）；
- 快照：TCG state 校验；
- 验证：UEFI arm64 Linux（AAVMF）能启动到用户态（作为 WoA 的固件/ACPI 基线）。

### P3 — Windows on Arm 11 LTSC（主目标）
- 启动链：EDK2 AAVMF（ArmVirtQemu）+ pflash vars；CPU 模型/ID 寄存器（Cortex-A57/Neoverse 风格）、
  EL2/PSCI 行为、PMU 探测适配；
- 设备：GICv3 ITS/MSI、SBSA UART（PL011 兼容）、xHCI USB HID（键鼠）、virtio-gpu/input、
  virtio-blk/scsi、virtio-net（可选）、SMBIOS、ACPI（GTDT/MADT/IORT/MCFG/DSDT）、TPM 可选；
- 引导：从 LTSC ISO/安装镜像（UEFI+GPT+FAT ESP）安装或直接部署 VHDX 到 virtio-blk，启动到桌面；
- 验证：CI/本地跑 WoA 11 LTSC 安装 + 首次启动到登录/桌面（截图/串口日志）。

### P5 — arm64 宿主 TCG emitter【2026-12-28 已完成】
- 新 `crates/easy-hypervisor-vmm/src/arch/aarch64/tcg/jit_arm64.rs`：AArch64 宿主 `Asm`，接口与
  x86-64 emitter 一致（`jit.rs` 的 `Asm` 方法面 + `setc_flag` 钩子）；逻辑寄存器映射到 AArch64
  物理寄存器（x4/x2/x3/x1/x0/x5-x9, x19-x23, SP），x16/x17 scratch；条件码按 x86 语义（`CC_B`=CF=1
  -> HS，`CC_AE`=CF=0 -> LO）；`setc_flag` 直接取 AArch64 NZCV.C（ADDS/SUBS 均已符合 A64 的 C 语义）。
  带 11 个编码/执行单测（3 个真实执行测试在 qemu-aarch64 下运行）。
- `jit.rs`/`trans.rs`/`cpu/mod.rs`/`cpu/mmu.rs` 的 `#[cfg(target_arch = "x86_64", unix)]` 放宽为
  `#[cfg(unix)]`；`trans.rs` 共用一份，按宿主 ISA 选择 emitter；`mod.rs` 在 aarch64 上挂载
  `jit_arm64`；`tests/jit_{check,fuzz,step_diff,kernel_diff}.rs` 改为 `#![cfg(unix)]`。
- 顺带修复：`neon.rs` 的 `simd_shift_imm` 位宽计算（`immh` 最高位索引），以及 `arch/aarch64/kvm.rs`
  两个单测在 aarch64 上的编译错误。
- 验证（aarch64-unknown-linux-gnu 交叉编译 + qemu-aarch64 用户态运行）：
  - `jit_arm64`：11 passed；
  - `jit_check`（JIT vs 解释器差分）：1 passed（4.39s）；
  - `jit_fuzz --ignored`（40000+60000 随机指令）：2 passed（72s，0 mismatch）；
  - `jit_step_diff --ignored`（真实内核 Image，50k/300k 指令）：passed；
  - `jit_kernel_diff --ignored`（真实内核 Image，100k 指令）：passed。
- 本地回归：`cargo test --workspace --locked --all-targets` 全过（491+28+19+11+1+34）；
  `cargo build --release -p easy-hypervisor-cli --locked` warning 6（基线一致）；
  `cargo check --target aarch64-apple-darwin` 与 `aarch64-unknown-linux-gnu`（vmm 全特性）通过。

### P4 — x86_64 guest TCG【2026-12-28 进行中：解释器已可启动 Linux bzImage 到内核早期初始化】
- 新 `crates/easy-hypervisor-vmm/src/arch/x86_64/tcg/{mod,cpu,exec,machine}.rs`：纯 Rust x86-64
  解释器（实模式/保护模式/长模式、4 级分页/PAE/32 位分页、异常/中断 5 字长模式帧 + IRETQ、
  MSR/CPUID、用户态 xAPIC 复用 `platform/lapic.rs`、`hv` trait 后端 `TcgX86`/`TcgX86Vm`/`TcgX86Vcpu`），
  与 `Devices` 通过 `Exit::Io`/PIO/MMIO 对接；`open_hypervisor` 在 TCG 下按 guest ISA 分发
  （`machine == Virt || arch == Aarch64` → `TcgAarch64`，否则 `TcgX86`）。
- 覆盖指令：MOV/ALU/shift/rotate(ROL/ROR/RCL/RCR/SHL/SHR/SAL/SAR)/IMUL/MUL/DIV/IDIV/CMOVcc/SETcc/
  MOVZX/MOVSX/MOVSXD/LEA/string(REP MOVS/STOS/LODS/SCAS/CMPS/INS/OUTS)/IN/OUT/stack/CALL/RET/RETFQ/
  IRETQ/INT/SYSCALL/SYSRET/SYSENTER/CPUID/RDTSC/RDTSCP/RDMSR/WRMSR/CR 访问/LGDT/LIDT/LTR/LLDT/
  CLTS/HLT/CLI/STI/x87 FNINIT/FXSAVE/XRSTOR/XGETBV/XSETBV/SHLD/SHRD/BT/BTS/BTR/BTC/BSF/BSR/
  POPCNT/TZCNT/LZCNT/XADD/CMPXCHG/CMPXCHG8B/16B/VEX 前缀 + BMI1/BMI2/RORX
  （ANDN/BLSR/BLSMSK/BLSI/BZHI/PEXT/PDEP/MULX/SHLX/SARX/SHRX/BEXTR）、最小 SSE（MOV/XOR/PXOR/MOVD）。
- 修复过程中定位的关键 bug：RIP 相对寻址在带立即数指令下必须用「整条指令结束后的 RIP」（延迟解析
  `riprel`）；长模式下 CS/SS/DS 描述符 L/DB/G 位布局；`retfq` 需加载 CS 描述符；字节寄存器
  AL..BL / AH..BH 与 REX 的别名规则；GDT/IDT 基址是线性地址需经分页读取；`0F 01` 分支吞掉
  LGDT/LIDT；shift 操作码表（/4 SHL /5 SHR /6 SAL /7 SAR）；64 位 TEST 立即数只编码 imm32；
  BSF/BSR 32 位下 `leading_zeros` 位宽；`0F 00` 组 LTR/SLDT；长模式中断帧必须压入 SS:RSP 五字。
- 现状（实测，7.3.7 内核，`ci/hvf-guest` 分支 `microvm-bzImage` 7.3.7）：`ehyp run`（machine=microvm,
  hypervisor=tcg）可完成 bzImage 解压、进入 64 位入口、跑过 `start_kernel` 到约 9s 的内核日志
  （`smpboot: Total of 1 processors activated`）；随后在 `kthread` 创建阶段 `current->stack`
  为 0 触发 NULL 解引用（`kthread+0x111`，`cmp qword [rax], 0x57ac6e9d`），尚未到 initramfs/用户态。
  7.3.9 内核（`/root/bt/bzImage`）已补 VEX/BMI 后可解压并进入内核，仍在早期初始化中（在
  `__delay`/`delay_tsc` 的 rdtsc 轮询处较慢）。
- `kthread` NULL 崩溃定位进展：`dup_task_struct`（`0xffffffff812718e1`）确实把新的栈指针写入
  `task+0x20`（`STKSET` 探针可见 `task+0x20 = 0xffffc900...`），之后 `current->stack` 被一次
  `memset`（`0xffffffff81e978da`，源自 `0xffffffff8123c070`/`0xffffffff8123c13f` 的
  `memset(rdi,0,0x240)` 路径）字节清零。该调用本不应覆盖 `task+0x20`（`task->stack`），怀疑
  解释器在计算该 memset 目标指针时某条指令（LEA/带位移寻址或高位截断）结果与硬件不符；下一步
  用 QEMU gdbstub 对照该调用点的 rdi/rbx 即可定位到具体指令。
- 单测：`tcg::tests` 9 passed（长模式 ALU/MOV、RIP 相对+立即数、LEA RIP 相对、字节寄存器别名/REX、
  MOVSXD、CPUID subleaf 枚举、CALL/RET 栈、分页直映射/缺页、CPUID 无 KVM paravirt/AVX）。
- 回归：`cargo test --workspace --locked --all-targets` 全过（500+28+19+11+1+34）；
  `cargo build --release -p easy-hypervisor-cli --locked` warning 6（基线一致）；
  aarch64 交叉 check（vmm 全特性）通过。
- 注：HVF-x86 CI（`hv-hvf-boot.yml`）已修复两处 macOS runner 问题：`actions/checkout` 拉取
  `ci/hvf-guest` 分支会卡死，改为带 `http.lowSpeed*` 限时/重试的 `git fetch`；vCPU 改用 5ms
  `hv_vcpu_run_until` deadline（VMX preemption timer）+ `EXIT_VMX_PREEMPT` 处理，避免永久
  VM-entry 导致线程不可杀。

### P4 — x86_64 guest 的 TCG（非硬件虚拟化兜底，可后置）
- 新写 `arch/x86_64/tcg/`：x86-64 指令语义（实模式/保护模式/长模式、分页、中断/异常）+ 复用同一套
  TB 缓存与 JIT 框架（`jit.rs`/`trans.rs` 的编码器可复用，A64 翻译规则另写）；
- 用途：aarch64 宿主、macOS/Windows 上无硬件虚拟化时跑 x86 guest；优先级低于 P2/P3。

### P5 — TCG arm64 宿主 emitter（可选兜底）
- 同一份 A64 IR，新增 AArch64 emitter（`jit_arm64.rs` + 相同 `trans.rs` 规则）；仅在没有
  KVM 的 arm64 宿主（arm64 Linux 无 `/dev/kvm`、旧机型、CI）使用；
- 预期 ~500–800 MIPS 量级。

### 关键设计原则（不变）
1. **guest 语义只写一份**（A64 译码/异常/TLB/PSCI 已有；x86 guest 后在 `arch/x86_64/tcg/` 同样分层）；
2. **emitter 按宿主 ISA 一份**（x86-64 已有、aarch64 可选、x86 guest 的 emitter 视 P4 共享）；
3. **后端按宿主 OS 一份**（KVM/WHPX/HVF-x86，TCG 跨 OS 纯 Rust）；
4. **设备模型/控制面/快照只写一份**，通过 `hv` trait 与 `Devices` 对接；arch 差异只留在 `arch/<isa>/` 与
   `sys.rs` 平台原语层。

### 里程碑验收
- M1（P0）：三 OS 交叉 check 全绿 + macOS arm64 CI 能跑 TCG 启动 Linux（仅验证编译/TCG，不把 macOS VM 当产品目标）。
- M2（P1）：x86_64 宿主 `ehyp run` + TCG 启动 arm64 Linux。
- M3（P2）：AAVMF UEFI arm64 Linux 启动到用户态（固件/ACPI/ITS 基线）。
- M4（P3）：**Windows on Arm 11 LTSC** 安装并启动到桌面。
- M5（P4/P5）：无硬件虚拟化时 x86/arm guest 都有 TCG 兜底。
