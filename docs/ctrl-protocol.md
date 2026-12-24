# easy-hypervisor 云桌面控制协议（`ehctrl` / `ech://`）

> 状态：**M1 + M3 + M4 已合并到 main（2026-12-24）**；M1 = raw BGRA + 输入/截图/鉴权，M3 = OpenH264 Annex-B + WebCodecs 解码（feature `ctrl-h264`，启用后只发 H.264，不做 raw 回退），M4 = virtio-snd PCM tap + Opus（feature `ctrl-opus`）+ WebAudio（默认开启）；无 token 时 auth 关闭、连接即 CONTROL。CLI：`--ctrl-listen`/`--ctrl-token`（`run`/`serve`）或 `[display] ctrl` / `ctrl_token`（`run`/`supervise` 子进程/默认隔离 `serve` 的 VM 子进程/`--standalone`），
或 `launch` 请求里的 `ctrl_listen`/`ctrl_token`；VNC 保留为兼容回退。目标：为 ehyp 设计一个全新的云桌面（远程显示 +
> 声音 + 输入 + 控制）协议，取代 VNC（RFB 3.8）作为默认远程桌面通道，同时保留 VNC 兼容作为
> 可选回退。
>
> 与 easystream（`est://`，已废弃）的关系：`est` 是一个“被流化的桌面就在本机用户空间”的协议
> （直接调 X11/Wayland/WGC/ScreenCaptureKit），服务端是桌面进程；ehyp 是 VMM，画面/声音/输入
> 的源在 **VMM 内部设备**（virtio-gpu / virtio-snd / virtio-input / xHCI HID），因此协议的数据
> 源自这几个设备，而不是宿主 OS。
>
> 本文档先定协议（线格式 + 语义 + 生命周期 + 安全 + 落地映射），实现随后按 §12 分阶段。

---

## 1. 设计目标与非目标

**目标**

1. **浏览器直连**：不装客户端，用 WebCodecs + WebAudio + WebSocket（或 WebTransport）即可显示、
   听音、操作；无 VNC 插件、无 noVNC/websockify 依赖。
2. **统一使用 VMM 设备作为数据源**（与 VNC 同层）：
   - 视频：`Devices::display_fb()`（framebuffer 设备发布的 BGRA 共享帧缓冲，`Framebuffer { pixels,
     width, height, generation }`），支持多 scanout / 多 display 设备。
   - 音频：`virtio_snd.rs` 的 playback PCM 旁路（`write_output` 处 tee），无需 guest 配合。
   - 输入：`input::InputEvent`（VIRTIO-INPUT，绝对坐标 ADP + 键）或 xHCI `HidQueue`（HID boot
     键盘 + tablet 绝对坐标），按 VM 里实际存在的设备选路。
   - 控制：`VmControl` / `Devices` / `control::VmContext`（暂停、快照、热插拔、停止等）。
3. **一条连接多路复用**：视频/音频/输入/请求响应/心跳同一条 WS（二进制帧），避免多端口。
4. **低延迟、低 CPU**：
   - 变化检测 + 脏矩形（以 tile 为单位），静态桌面零编码、零带宽。
   - 服务端**按 viewer 一个编码管线**，源帧共享（一帧只读一次内存）。
   - 慢客户端有界队列丢帧，不拖慢别人。
5. **Web 友好**：H.264 Annex-B（WebCodecs 原生）、VP9/AV1 可选；Opus 音频（WebAudio）；
   无编码器时 fallback 到原始 BGRA tile（Canvas 直接画）或 PNG/WebP，保证任何构建可用。
6. **最小依赖**：编码器（x264/VAAPI/Media Foundation/VideoToolbox）与 Opus 都是**可选 feature**；
   纯 Rust 构建（microvm 最简构建）也能出画面（raw/PNG）和输入。
7. **可演进**：类型帧 + 长度前缀 + `flags`，未知类型可跳过；`Hello` 尾部追加块扩展；协议版本
   downgrade 规则明确。
8. **安全**：VIEW（只读默认）/CONTROL 双模式 + token；wss/TLS 由部署提供；每个 viewer 独立
   `ConfigSet`；多 viewer 时有明确的输入控制权策略。

**非目标**

- 不做 3D 渲染/游戏串流级别的 GPU 零拷贝（vhost-user-gpu/virgl 不在本协议范围）。
- 不做 a11y（AT-SPI/UIA/AX）树：那是 guest 内 agent/evcore 的职责，不放进显示流协议。
- 不替代 `agent`/EVRP 控制通道（会话内命令执行、文件传输仍走既有 daemon/agent 链路，或单独
  HTTP API）；本协议只做“看、听、点、配置”。
- 不做多用户并发编辑同一桌面（一个 VM 一个控制者；可多个只读 viewer）。

---

## 2. 与 easystream `est://` 相比的取舍

| 主题 | `est://`（easystream） | ehctrl（本设计） |
|---|---|---|
| 数据源 | 宿主桌面（X11/Wayland/WGC/SCK） | **VMM 设备**（virtio-gpu/framebuffer、virtio-snd、VIRTIO-INPUT/HID） |
| 传输 | 裸 TCP 48079；无 TLS | WebSocket 二进制（wss 可选），默认 `ws://<daemon>:<port>/ctrl`；无额外端口 |
| 帧头 | `type u8 | flags u8 | len u32`（6 字节） | `type u8 | flags u8 | len u32`（6 字节）+ 语义化 flags（分片/压缩） |
| 视频 | H.264 Annex-B（x264/VAAPI/MFT/VT） | H.264 Annex-B + 可选 VP9/AV1；**必须支持 raw BGRA tile / PNG 回退** |
| 音频 | Opus 20ms/48k/2ch，按连接 opt-in | 相同，但源为 virtio-snd playback PCM 旁路 |
| 输入 | 按平台后端（XTest/wlr/portal） | 设备无关归一化坐标 + HID usage / Linux keycode；适配 InputEvent + HidQueue |
| 配置 | `ConfigSet` 全局，多 viewer 相互影响 | **每连接** `ConfigSet`；源帧共享、每 viewer 编码（可共享编码器时才共享） |
| 握手 | Hello 仅 7+8+8 字节，含 video block（追加） | Hello + 可选 capabilities 块；追加兼容 |
| 权限 | VIEW（默认只读）/CONTROL token | 同，+ 多 viewer 输入控制权（controller 独占/可配置共享） |
| 低频操作 | 截图/剪贴板也在 est 连接里 | 截图/剪贴板/会话管理走 **HTTP `/api/*`**；帧里只保留高频输入/PLI/配置 |
| 多屏 | 单屏 | `display_id` 字段 + 多 scanout |
| 无编码器环境 | 不支持 | raw tile/PNG 回退 |
| 断线重连 | 无定义（重连等 Hello+IDR） | 定义 `Resume`（seq）+ 重连必发 Hello/IDR |

---

## 3. 传输层

- **主传输**：WebSocket（RFC 6455），二进制消息（opcode 0x2），路径 `/ctrl`（或 `/api/ctrl`）。
  - 默认端口复用 daemon 的 HTTP 端口（`serve --listen`）；`--ctrl-listen <addr>` 可另起独立端口。
  - 可选 `wss://`（TLS 终止可由 ehyp 内置 rustls 或前置代理提供；协议本身不绑定 TLS）。
  - 浏览器端 `Sec-WebSocket-Protocol: ehctrl.v1` 或首帧 `Auth`。保留原因是有些反向代理会要求
    子协议才会透传 binary。
  - 每条 WS 消息对应**一个或多个完整的 ehctrl 帧**；**接收方必须按字节流重组**（不要假设一条
    WS 消息 == 一帧；代理/分片可能拆开或合并）。发送方尽量一条消息一帧，>64KiB 的帧按 flags
    分片（见 §4）。
- **备选传输**：WebTransport（QUIC）——未来可选；协议帧格式不变，视频可以走不可靠数据报
  （丢失即等下一个 IDR/下一帧），音频走数据报；首批实现不做。
- 帧内所有整数为**大端**（与 est 一致；H.264/Opus payload 是 codec 原始字节流）。
- `Ping/Pong` 为应用层 keepalive；WS 层 Ping 也可用，但应用层 Ping 带延迟测量（客户端可算 RTT）。

---

## 4. 帧格式

```
 0        1        2                5                              N
+--------+--------+----------------+-------------------------------+
| type   | flags  | length (u32)   | payload (length bytes)        |
+--------+--------+----------------+-------------------------------+
```
- `type u8`：见 §5 类型表；**未知 type MUST 按 length 跳过**（不关闭连接）。
- `flags u8`：
  - bit0 `MORE`：payload 不是最后一帧（分片），接收方累积直到 `MORE=0`（同一 type 且 length 累加）。
    用于大 IDR 帧/大 PNG，避免一次性大内存分配。
  - bit1 `COMPRESSED`：payload 是 zstd 压缩后的内容（仅对声明支持压缩的 type，如 `VideoRaw`、
    `Screenshot`、`ClipData`）；`Video`/`Audio` 不应置该位（已是压缩码流）。
  - bit2 `KEYFRAME`：仅 `Video` 使用，标识该 AU 以 IDR 开头（SPS/PPS 前置）。
  - bit3 `DISPLAY`：保留给多屏扩展（或直接用 payload 字段）。
  - bit4..7：保留，必须为 0，接收方忽略未知位。
- `length` 是 payload 字节数（未压缩长度）；**payload 只有前 `length` 字节**。
- 最大帧大小：建议 `16 MiB`（超限视为协议错误；分片时每片 ≤1 MiB）。

---

## 5. 类型表（`ehctrl.v1`）

> 方向：C→S 客户端到服务端，S→C 服务端到客户端。请求/响应类一律带 `u32 id`（客户端生成、服务端
> 原样回显；同一连接可多个 in-flight）。

### 5.1 会话/握手

| type | 名称 | 方向 | payload |
|---|---|---|---|
| 0x01 | `Hello` | S→C | version u8, caps u32, n_display u8, 每 display: (id u8, w u16, h u16, fps u8, rotation u8), 尾部可选块（见 §5.2） |
| 0x02 | `HelloAck` | C→S | version u8, client name (u8 len + utf8), 选择的 codec u8, flags u32 |
| 0x03 | `Auth` | C→S | token (utf8 bytes) |
| 0x04 | `AuthOk` | S→C | mode u8 (0=view, 1=control), control_holder u8 (0=no one,1=current conn,2=another conn) |
| 0x7F | `Close` | 双向 | reason u8, 可选 utf8 说明 |
| 0x50 | `Ping` | 双向 | opaque bytes |
| 0x51 | `Pong` | 双向 | opaque bytes（回显） |

**Hello 固定部分**（向后兼容：新字段只追加在尾部）：
```
offset 0:  u8 version = 1
offset 1:  u32 caps (bit0 video, bit1 audio, bit2 input, bit3 config, bit4 screenshot, bit5 clipboard, bit6 multi_display)
offset 5:  u8 n_display
offset 6..: 每 display 6 字节: id u8, width u16, height u16, fps u8, rotation u8 (0/90/180/270)
```
**尾部可选块**（每块以 `u8 tag, u16 len, bytes[len]` 编码；老客户端按 len 跳过未知 tag）：

| tag | 块 | 内容 |
|---|---|---|
| 0x01 | `VideoBlock` | codec_list u16 位图（bit0 H.264 AnxB, bit1 VP9, bit2 AV1, bit3 raw BGRA tile, bit4 PNG, bit5 WebP）, active_codec u8, encoder u8（0 未知/1 x264/2 VAAPI/3 MFT/4 VideoToolbox/5 MediaCodec/6 raw）, flags u8（bit0 硬件加速, bit1 运行时可 ConfigSet）, bitrate u32, keyint u8, enc_width u16, enc_height u16 |
| 0x02 | `AudioBlock` | hasAudio u8, codec u8 (1=Opus), sampleRate u32, channels u8, frame_ms u8 |
| 0x03 | `InputBlock` | abs_pointer u8, multi_touch u8, keyboard u8, clipboard u8, key_layout u8 (0=us) |
| 0x04 | `ServerBlock` | name (u8 len+utf8), protocol_min u8, protocol_max u8 |

**规则**：
- 服务端 accept 后**立刻**发 `Hello`（不等编码器/GPU 就绪；用已知尺寸，真实尺寸等设备发布后发
  `Hello` 更新——`Hello` 是几何/配置的唯一权威）。
- 客户端收到 Hello 后用 `HelloAck` 选择 codec；服务端随后开始为该连接推流。
- `Hello` 可在会话中再次发送（分辨率变化、ConfigSet 成功、设备热插拔/多屏变化）；客户端必须重新
  配置解码器。**发送顺序**：新 Hello 必须在对应 codec 配置生效后的第一帧之前到达。

### 5.2 视频（S→C）

| type | 名称 | payload |
|---|---|---|
| 0x10 | `Video` | display_id u8, codec u8, seq u64, pts_us u64, payload (H.264 Annex-B AU / VP9 / AV1；KEYFRAME flag 置位时以 SPS/PPS 或 extradata 开头) |
| 0x11 | `VideoRaw` | display_id u8, seq u64, pts_us u64, flags u8（bit0 keyframe/full, bit1 compressed-zstd）, x u16, y u16, w u16, h u16, bpp u8 (4=BGRA), bytes (BGRA 或压缩后 BGRA，tightly packed；full 时 x=y=0 且 w,h=display 尺寸) |

- `seq` 每 display 递增（u64，溢出按回绕处理）；客户端可据此丢弃乱序/旧帧（WS 是有序的，但
  应用层丢帧/重连恢复时需要）。
- `pts_us` 单调（相对于会话/VM 启动的微秒），音画同步用。
- `VideoRaw` 是**无编码器**路径：服务端以 tile（如 64×64 或整帧）发送变化的 BGRA 区域；浏览器
  用 `ctx.putImageData` 或 WebGL 上屏。它必须支持，确保任何 ehyp 构建（无 x264/VAAPI/系统 opus）
  也能工作。
- `Video` 帧一帧一个 AU；`flags.KEYFRAME` 置位时，H.264 负载必须是 `SPS PPS IDR` 序列（或首帧
  的 `SPS PPS I...`），保证中途加入的 viewer 立即能解。
- H.264 只使用 Baseline/Main 中 WebCodecs 支持的部分；H.264 4:2:0 要求宽高为偶数（服务端缩放
  时取偶）。

### 5.3 音频（S→C）

| type | 名称 | payload |
|---|---|---|
| 0x20 | `Audio` | seq u32, pts_us u64, payload (Opus packet) |
| 0x21 | `AudioReq` | C→S，空；开启本连接音频 |
| 0x22 | `AudioOff` | C→S，空；关闭本连接音频（视频不受影响） |

- `Hello.AudioBlock.hasAudio` 只在**服务端确实能产出 PCM**（virtio-snd playback 有数据，或
  实现了 capture）时为 1；否则为 0 且不发 Audio 帧。
- Opus 48 kHz、2ch、20 ms 帧（每帧 960 samples/channel），丢帧由客户端 PLC 处理。
- 默认 `AudioOff`，客户端发 `AudioReq` 后才推；关闭省宽带。

### 5.4 输入（C→S，CONTROL 模式才执行）

| type | 名称 | payload |
|---|---|---|
| 0x30 | `PointerMove` | display_id u8, x u16, y u16（**归一化 0..32767**，或 `flags` 位表示像素坐标） |
| 0x31 | `PointerButton` | display_id u8, button u8 (0=left,1=middle,2=right,3=back,4=forward), down u8 |
| 0x32 | `PointerScroll` | display_id u8, dx i16, dy i16（i16 单位：scroll “notch”/像素，客户端按浏览器 delta 换算） |
| 0x33 | `Key` | name_len u8, name[name_len] (utf8，如 "Return","F5","a"), down u8, mods u8（修饰键位图：bit0 Ctrl,bit1 Shift,bit2 Alt,bit3 Meta） |
| 0x34 | `Text` | utf8 bytes（逐字符 keysym→按下/抬起，用于输入法/粘贴文本） |
| 0x35 | `KeyReleaseAll` | 空（失焦/断线时释放所有键，防卡键） |

- **坐标归一化**（0..32767）而不是像素：服务端把它映射到当前 display 的 framebuffer 尺寸，再
  决定如何注入（HID tablet 的绝对坐标 / VIRTIO-INPUT ABS_X/ABS_Y）。这解决 est 中 Android
  的 device-vs-stream 坐标问题，以及不同 viewer 用不同 ConfigSet 分辨率的问题。
- `Key` 用**键名**而非宿主键码：服务端把它转成 guest 键码（Linux input keycode for VIRTIO-INPUT，
  HID usage for xHCI boot 键盘）。键名表采用 W3C `KeyboardEvent.key` 值（"a","A","Enter","Escape",
  "ArrowLeft","F1"…）外加单字符。`mods` 用于 Ctrl+C 这类组合；`Text` 用于直接输入字符串。
- 输入注入选择：
  - VM 有 `hid`（xHCI keyboard/tablet）：`HidEvent::RawKey`/`Pointer`（绝对坐标 0..0x7fff）。
  - 无 xHCI（microvm，VIRTIO-INPUT）：`input::InputEvent::{key, abs, rel, syn}` + wake。
  - 都没有（无输入设备的构建）：服务端在 Hello 的 InputBlock 里置 `input=0`，输入帧被忽略。

### 5.5 配置/质量（C→S，CONTROL 模式）

| type | 名称 | 方向 | payload |
|---|---|---|---|
| 0x40 | `ConfigSet` | C→S | display_id u8, 然后按 est 的 has* 布局：hasWidth u8 + u16 width, hasHeight u8 + u16 height, hasFps u8 + u8 fps, hasBitrate u8 + u32 bitrate, hasEncoder u8 + u8 encoder, hasCodec u8 + u8 codec, hasQuality u8 + u8 quality |
| 0x41 | `ConfigAck` | S→C | ok u8, errLen u8, err[errLen] |
| 0x42 | `KeyFrameReq` | C→S | display_id u8（0xFF=全部） |
| 0x43 | `Stats` | S→C | 可选诊断：encoder, fps_actual u32, bitrate_actual u32, dropped_frames u32, queue_depth u32, rtt_us u32 |

- 语义同 est：每字段独立 has*；缺省不改；服务端校验失败返回 `ok=0` + 原因且**不改**配置；
  成功则**重建该连接编码器 → 强制 IDR → 发新 Hello → ConfigAck**（顺序固定；对全局共享的
  几何变化，向所有受影响连接发新 Hello）。
- 每连接独立配置：一个 viewer 改 720p/2Mbps 不影响别人（服务端为每个订阅者维护编码状态；
  若实现为共享编码器则改为全局配置并拒绝多 viewer 不同参数——v1 建议**每 viewer 独立**，
  源帧共享、编码器 per-viewer，CPU 上限由最大 viewer 数限制）。
- `KeyFrameReq` 不是 mutation，VIEW 模式也允许；N 个请求在一个帧间隔内合并为一个 IDR。
- 自适应码率：客户端负责（服务端不做网络拥塞估计，因为中间可能有 WS 代理/反向代理）；客户端
  按帧到达慢/队列增长降 bitrate，稳定几秒回升但不超过用户选的档位，不重试被拒的值。
- 质量预设（纯客户端约定，线协议只传显式字段）：
  - SD：长边 1280，fps 30，3 Mbps
  - HD：长边 1920，fps 30，8 Mbps
  - native：采集尺寸，fps 30，20 Mbps

### 5.6 低频请求/响应（C→S 或 S→C；均带 id）

| type | 名称 | 方向 | payload |
|---|---|---|---|
| 0x60 | `ShotReq` | C→S | id u32, display_id u8, region (u8 len + "x,y,w,h" 或空=全屏), format u8 (0=PNG,1=JPEG,2=WebP) |
| 0x61 | `ShotResp` | S→C | id u32, status u8 (0=ok,errno), format u8, u32 len, bytes |
| 0x62 | `ClipGet` | C→S | id u32 |
| 0x63 | `ClipData` | S→C | id u32, status u8, u32 len, utf8 |
| 0x64 | `ClipSet` | C→S | id u32, u32 len, utf8（CONTROL 才执行） |
| 0x65 | `CursorSet` | S→C | id u32, hotspot_x u16, hotspot_y u16, w u16, h u16, RGBA（可选：guest 光标形状；v1 可只发默认光标） |
| 0x66 | `Bell` | S→C | 空（可选：guest bell/响铃） |

> 截图与剪贴板既可在帧里请求，也可由既有 HTTP `/api/screen.png` / `/api/command` 提供；v1 推荐
> 保留帧内 `ShotReq`（浏览器直接取 PNG，不用二次 HTTP），HTTP 接口保持兼容。

### 5.7 控制/生命周期（可选，daemon 控制面复用）

`0x70` 起保留给“会话内 VM 控制”（pause、resume、snapshot、hotplug、agent exec 等），但**v1 不
放进本协议**：这些操作走 `POST /api/command`（已有 HTTP 控制面，带 `id`/错误语义/超时），由一个
带 CONTROL token 的客户端调用；本协议只负责流媒体路径。若未来要“单连接全控制”，在 0x70+ 加
`Cmd`/`CmdResult`（带 id），不破坏现有类型。

---

## 6. 握手与会话时序

```
client                              server (ehyp daemon / VMM)
  |--------- WS upgrade /ctrl --------------->|
  |<-------- Hello (v1, displays, caps) ------|   (立即发送，不阻塞于设备初始化)
  |-------- HelloAck (version, codec) -------->|
  |-------- [Auth token] -------------------->|
  |<------- AuthOk (mode=view|control) -------|
  |-------- [ConfigSet / KeyFrameReq] ------->|   (可选，VIEW 只读不可 ConfigSet)
  |<------- ConfigAck / Hello (new geom) -----|
  |<------- Video (AU, KEYFRAME) -------------|   (订阅后首帧必须是 IDR)
  |<------- Video ... Audio ... ------------->|
  |-------- PointerMove/Button/Key/Text ----->|   (仅 CONTROL 执行)
  |<------- ConfigAck / ShotResp / ClipData --|
  |-------- Ping ---->|<--------- Pong -------|
```

- **VIEW 是默认**（未发 Auth 或 token 错）：允许视频、音频、截图、剪贴板读、Ping、KeyFrameReq；
  丢弃一切 mutation（输入、ConfigSet、ClipSet）。
- **CONTROL** 需要正确 token（常量时间比较）。无 token 配置时（开发模式）默认 CONTROL 并打警告。
- **多 viewer 输入控制权**：`AuthOk.control_holder` 告知本连接是否持有输入控制权；默认
  **first-controller-wins**（第一个 CONTROL 连接持有）；其他 CONTROL 连接可发 `Auth` 重新请求或
  新增 `0x44 GrabInput/GrabAck`（可选）。v1 简化：允许所有 CONTROL 连接输入（last-write-wins），
  文档标注；后续加独占开关。
- **重连/Resume**（可选 0x44 `Resume` 带 `last_seq`）：服务端收到后直接发新 Hello + 强制 IDR，
  客户端重置解码器；不重放旧帧。v1 先做“重连即新会话”。
- **编码器/GPU 晚就绪**：Hello 可先带 `caps=0`，设备就绪（framebuffer 有非零尺寸）后发新 Hello；
  客户端据此开始订阅。服务端也可立即返回 Hello 表明“正在启动”。

---

## 7. 服务端数据源映射（VMM 设备）

| 通道 | VMM 源 | 获取方式 |
|---|---|---|
| 视频 | `Devices::display_fb()`（`Framebuffer{pixels,width,height,generation}`） | 每个 Viewer 负责 `Devices::refresh_display()` 前把设备内部共享缓冲同步到 `Framebuffer`（`Vga`/`VirtioPciGpu::refresh_display`，BochsVBE/virtio-gpu/stdvga 都已实现）；读 `Framebuffer` 得 BGRA 像素 |
| 多屏 | 多 `Framebuffer` 设备 / `virtio-gpu` 的 `MAX_SCANOUTS` | v1 先只发 `display_fb()` 这一块（主屏）；`Hello.n_display` 报 1；多扫显作为扩展 |
| 音频 | `VirtioSndCore::write_output(&mut self, data: &[u8])` 的 playback PCM | 在 `write_output` 里把 PCM 复制一份给可选的 `SndTap`（有界 ring buffer/广播）；没有 sink 或未启用时不占用。**不依赖 guest 配合**，guest 播放什么就传什么 |
| 输入 | `VmControl.hid: Option<HidQueue>`（xHCI 键盘/平板）和 `VmControl.input`（`Arc<Mutex<VecDeque<InputEvent>>>`） | `InputBlock` 里报告存在哪个（或两个都支持）；坐标归一化到设备期望范围（HID 0..0x7fff，InputEvent 由 virtio-input 设备处理） |
| 截图 | `Devices::refresh_display()` + `Framebuffer` → PNG 编码 | 复用 daemon 已有 `png.rs` 或 `vmm` 侧的编码函数（避免额外依赖） |
| 控制 | `VmControl.ctl: VmContext` | pause/resume/stop/snapshot 等（走 HTTP `/api/command`） |
| 剪贴板 | 目前 VMM 无 guest 剪贴板通道 | `clipboard` 能力先置 0（或只支持 host 端缓存，不注入 guest）；等背景 agent/evcore 支持剪贴板后再开 |

**统一到“VMM 设备”的要点**（与用户要求一致）：
- 所有远端显示/声音/输入后端都从 `Devices`/`VmControl` 取，**不在 guest 内运行 easystream 类
  daemon**；同一个 `ehyp` 二进制既是 VMM 也是流媒体服务器。
- 由于 xHCI/input/framebuffer 都是 per-VM 的（`VmControl` 持有），多 VM（默认隔离 leader）天然隔离：
  每个 VM 的 WS 会话只读它自己的 `fb/hid/input`。
- 复用现有 `defer::EventSignal` 作为“帧变化/音频数据”唤醒：设备完成/帧发布时 signal，服务端
  pump 任务（tokio task）`select!` 等待，不忙等。

---

## 8. 安全模型

- **角色**：VIEW（默认，只读）/CONTROL；`Auth` 令牌来自配置/CLI（每个 VM 或 daemon 级别）。
  - token 比较常量时间；错误/缺失 → VIEW（不报错、不提示 token 是否正确）。
  - VIEW 丢弃所有 mutation type（输入 0x30–0x35、ConfigSet 0x40、ClipSet 0x64，及未来 0x70+
    控制）；KeyFrameReq 允许。
- **传输**：推荐 `wss`（TLS 由 ehyp 内置 rustls 或反向代理终止）；`ws` 仅在受信内网/loopback
  使用，启动时日志告警。HTTP 控制面 `/api/command` 也应有 token（当前 daemon 无鉴权，云桌面
  部署必须前置代理或加 token——列入实现 TODO）。
- **资源限制**：每 VM 最大 viewer 数（建议 4）；每连接视频有界队列（丢帧）；单帧最大 16MiB；
  请求 id 限流；帧率/bitrate 上下限（est 的 100kbps..50Mbps、64..7680、1..120fps 可参考）。
- **不信任客户端**：所有长度/坐标/字段都做范围与边界检查；分片重组有上限；不 panic、不 OOM
  （Rust 安全 + fuzz 测试覆盖）。
- **隐私**：VIEW 也可能看到桌面；默认绑定 loopback，外部暴露需显式配置。

---

## 9. 代码结构建议（`feat/ctrl` 分支）

在 `crates/easy-hypervisor-vmm` 新增 `ctrl` 模块（或独立 crate `easy-hypervisor-ctrl`，先放 vmm）：

```
crates/easy-hypervisor-vmm/src/ctrl/
  mod.rs        协议常量/类型/帧编解码（纯函数，可单测）
  codec.rs      帧 encode/decode、分片重组、压缩标志
  protocol.rs   Hello/配置/输入 结构体与序列化（大端，手写，不用 serde）
  server.rs     WS 会话管理（tokio task、每连接状态机、订阅/广播）
  video.rs      变化检测（tile 脏区）+ 编码器 trait（RawTile 内置；H.264/VP9 feature）
  audio.rs      SndTap（virtio-snd payload 旁路 ring）+ Opus 编码器 trait（feature）
  input.rs      InputSink trait（HidQueue / InputEvent 两种实现）
  auth.rs       VIEW/CONTROL token 校验（常量时间）
crates/easy-hypervisor-cli/src/daemon.rs  --ctrl-listen <addr>；HTTP Upgrade /ctrl 入口；会话表
```

- 不引入重型异步 HTTP 框架（daemon 目前是手写 TcpListener）：WS 升级/帧解析可手写（RFC 6455
  server 握手 + 掩码解帧 + 文本/二进制/close/ping），或少量引入 `tokio-tungstenite`（与现有
  tokio 依赖匹配；需评估是否允许新依赖）。方案 A（手写 ~200 行）无新依赖，适合最小原型。
- 编码器：
  - RawTile：纯 Rust，任何构建可用（BGRA tile，zstd 可选压缩）。
  - H.264：feature `ctrl-h264`，Linux 用 libx264（可选 system lib 或 `x264` crate/FFmpeg），
    VAAPI 可选；Windows MFT / macOS VideoToolbox 不做首批。
  - Opus：feature `ctrl-opus`，用 `audiopus`/`opus` crate 或系统 libopus；无则 `hasAudio=0`。
- 数据源回调（VMM 侧）：
  - `VirtioSndCore` 增加 `set_pcm_tap(Arc<...>)`，在 `write_output` 里 tee。
  - `Devices`/`VmControl` 已暴露 `display_fb()`、`input_queue()`、`hid`，直接复用。
  - 帧变化：在 `Framebuffer::generation` 变化/publish 时通知；或 server pump 定时（如 60fps）
    检查 generation + 脏 tile。

---

## 10. 交互细节（避免 est 踩过的坑）

1. **握手不阻塞**：accept → 立刻发 Hello（已知的 display 尺寸或 0）→ 再初始化编码器/等待设备；
   设备就绪发新 Hello。est 因 portal 阻塞握手看起来像“坏掉”。
2. **WS 是字节流**：接收侧按累积 buffer 解析帧（est e2e 脚本明确记录了 ws 分帧与 est 分帧不一
   致的问题）。
3. **新几何/新编码器**：必须按 新 Hello → 首个新帧（IDR）→ ConfigAck 的顺序（est 语义）；并
   向**所有**受影响的 viewer 发 Hello，而不只是发起 ConfigSet 的那一个。
4. **IDR 合并**：KeyFrameReq/新订阅/keepalive 共用一个 latch，一个帧间隔一个 IDR。
5. **静态桌面**：变化检测跳过编码；每 ~0.5s（15 帧）强制一个 keepalive/keyframe，避免画面永远
   不动时晚加入者看不到。不应每帧全屏拷贝（复用 buffer，避免 est 记的 OOM 问题）。
6. **音频**：只在真有 PCM 时 `hasAudio=1`；probe 可异步（先 Hello 说 0，后端就绪后新 Hello 更新）；
   没数据就静默不推，不影响视频。播放 PCM 旁路要限速/有界 ring，防止 guest 高速写导致内存涨。
7. **慢 viewer**：有界队列 + try_send 丢帧（视频）、音频队列稍大；不要阻塞共享编码 pump。
8. **输入释放**：连接断开/失焦 → 释放所有按下的键和按钮（`KeyReleaseAll` 语义），避免 guest
   卡 Ctrl/Alt。
9. **坐标**：归一化 + 服务端按当前 display 几何反算；缩放（SD/HD）时也用当前显示几何而不是
   编码尺寸（est 的 Android 坑）。
10. **flags/未知类型**：接收方必须跳过未知类型与未知 flags 位，不能断开；发送方不能假定对方懂
    压缩位。

---

## 11. 最小可行协议（v1 实现范围，建议首批）

1. 传输：WS 二进制，`/ctrl`，手写 RFC6455 握手/帧（无新依赖），单连接字节流解析。
2. 握手：`Hello`（display 0 的 w/h/fps + VideoBlock with raw codec + InputBlock）+ `HelloAck`
   + `Auth`/`AuthOk`（VIEW/CONTROL）。
3. 视频：`VideoRaw`（BGRA tile，整帧或 64×64 tile 脏区；可选 zstd 压缩）；变化检测 + 静态
   keepalive；每 viewer 有界队列。
4. 音频：`AudioReq`/`AudioOff` + `Audio`（Opus）；`SndTap` 接 `virtio-snd` playback PCM；
   无 Opus/无数据时 `hasAudio=0`（无任何新依赖也能跑）。
5. 输入：`PointerMove/Button/Scroll`、`Key`、`Text`、`KeyReleaseAll` → `HidQueue`/`InputEvent`。
6. 请求：`ShotReq/ShotResp`（PNG，复用现有编码）、`Ping/Pong`、`Close`。
7. 配置：`ConfigSet`（分辨率/缩放/fps/bitrate）+ `KeyFrameReq`（raw 模式下等价于强制整帧）。
8. 浏览器最小页面：一个静态 HTML（Canvas + `VideoRaw`/`VideoDecoder` + WebAudio + 输入事件），
   由 daemon 提供 `GET /ctrl` 静态资源（可内嵌或从磁盘读），演示“打开浏览器就能看/点”。
9. 测试：协议 codec 单测/fuzz（随机字节、截断、超大长度、分片重组、未知类型跳过）；ehyp
   daemon 集成测试（内存 fb + HID 队列模拟，无 KVM 也可测会话状态机）；kvmdev-ctrl pod 上
   真实 Linux guest 冒烟（`--ctrl-listen` + curl/websocket 客户端验证 Hello/VideoRaw/输入）。

**v1 不做**：H.264/VP9/AV1 编码、多屏、剪贴板注入 guest、音频 capture 流、WebTransport、
TLS 内置、a11y、多控制者抢占。

## 12. 里程碑

| 阶段 | 内容 | 验收 |
|---|---|---|
| M1（协议+原型） | 帧 codec + Hello/Auth/VideoRaw/RawTile + Input + Ping + Shot + 单测/fuzz；daemon `--ctrl-listen` WS 入口 + 最小 HTML | 单元测试全过；kvmdev-ctrl 上 Linux guest 浏览器/脚本可看画面、点、打字 |
| M2（配置与体验） | ConfigSet/KeyFrameReq/静态 keepalive/多 viewer 独立参数/资源限制/日志与 Stats | 两 viewer 不同分辨率/码率互不影响；慢客户端丢帧不拖慢别人 |
| M3（H.264） | `ctrl-h264` feature（x264/VAAPI 可选）+ WebCodecs；保留 raw 回退 | 1080p 流 CPU 明显低于 raw；无 x264 构建仍能 raw 显示 |
| M4（音频） | `SndTap` + `ctrl-opus` + AudioReq/Off + 延迟/同步；`hasAudio` 探测 | guest 播放音在浏览器 WebAudio 中可听，无音频构建正常无音频 |
| M5（安全/多屏/部署） | wss、token 配置化、多 display、剪贴板（若 guest 侧支持）、`--multi` 隔离、文档/浏览器 UI 完善 | 多 VM 并发 viewer；VIEW/CONTROL 测试；fuzz/回归；文档同步 |

---

## 13. 与现有 ehyp 组件的接口清单（实现时改这些文件）

- `crates/easy-hypervisor-vmm/src/framebuffer.rs`：`Framebuffer`（已有）——可选加 `dirty`/tile 版本。
- `crates/easy-hypervisor-vmm/src/devices.rs`：`display_fb()`、`refresh_display()`、`input_queue()`（已有）。
- `crates/easy-hypervisor-vmm/src/virtio_snd.rs`：`write_output()` 旁路 tap；新增 `set_pcm_tap()`。
- `crates/easy-hypervisor-vmm/src/input.rs`：`HidQueue`/`InputEvent`（已有）。
- `crates/easy-hypervisor-cli/src/daemon.rs`：`--ctrl-listen`、`VmControl` 增加 `ctrl` 句柄、会话表、
  HTTP `/ctrl` 静态页或 WS 升级、token 配置。
- `crates/easy-hypervisor-cli/src/main.rs`：serve/supervise/run 的 ctrl 端口参数透传；`--multi` 按
  `vm_id` 找 `VmControl`。
- `docs/configuration.md`：新 `[ctrl]` / `--ctrl-listen` / token 配置说明（M1 后补）。
- 测试：`crates/easy-hypervisor-vmm/tests/ctrl_*.rs`（codec/fuzz）与 `#[cfg(test)]` 会话状态机。

---

## 14. 参考

- easystream（已废弃）：`https://github.com/easydev-org/easystream`（`EST.md`、`src/est.rs`、
  `src/vcfg.rs`、`src/auth.rs`、`src/audio.rs`）——本设计的 Hello/ConfigSet/KeyFrameReq/Auth/音频
  opt-in/单管线扇出/客户端码率自适应等语义均借鉴自它。
- VNC/RFB 3.8：`crates/easy-hypervisor-vmm/src/vnc.rs`（ehyp 现有实现，保留为兼容后端）。
- 设备侧：`virtio_gpu.rs`（scanout/shared_fb）、`vga.rs`（BochsVBE）、`virtio_snd.rs`、
  `input.rs`（VIRTIO-INPUT + xHCI HID）。
