# easy-hypervisor evio 开发者文档 (Develop.md)

最后更新：2026-12-29（UTC）

## 0. 一句话概况

目标是让 easy-vm-virtio 的 8+2 个设备统一使用 evio-channel（控制面）与 evio-shmem（数据面），
同时保留标准 virtio 兼容与回退路径；当前 Phases A–I 已完成并实机验证，Phase J 的收尾还差：
Windows bake 用新 ISO 重跑的结果、Windows smoke 重跑、以及 macOS bake 受 KDK 阻塞的确认。

完整逐轮调试记录（数值证据、命令输出、根因分析）请读：
**`/work/docs/evio-windows-macos-bake.md`**（2199 行，所有实验/结论都在里面）。

## 1. 仓库与代码状态（全部已推送到 easydev-org，工作区干净）

| 仓库 | 分支 | 本地/远端 HEAD | 说明 |
|---|---|---|---|
| `easydev-org/easy-hypervisor` | `feat/evio` | `9c581c9`（已推送） | VMM/CLI：evio-channel 控制面、evio-shmem 数据面、evio-blk 卷表与热插拔、evio-net port 热插拔、STATS、批量 doorbell；`9c581c9` 修复 evio-blk `reserved` 字段被原生驱动写非零导致 IOERR 的回归。`ci.yml` 在 `9c581c9` 上已跑绿（run 52380220098）。 |
| `easydev-org/easy-vm-virtio` | `feat/darwin-gpu` | `11f7efe`（已推送） | 各 OS shim + virtio-core。最新提交：`11f7efe` macOS EvioNetPort 在父接口 BSD attach 后再 attach；`c29a478` EvProc 槽位回收；`9943b0e` EvioNetPort registerService；`f834b4b` Windows evio-gpu 同 boot 重排 sticky；`c588bc1` Linux/FreeBSD GPU dirty-band；`dbb7315`/`3941214`/`d2eb9d6` macOS/Windows/FreeBSD port 热插拔。另有合并分支 `feat/evio` @ `c9dc75d`。 |
| `easydev-org/easyvm-windows` | `main` | `f7e7bc9`（已推送） | Windows bake/smoke CI。最新：`f7e7bc9` ehyp-smoke 配置写 `[virtio.evio-channel] listen="evrp:"`；`3a52e07` 给 bake/smoke/upgrade action 装 `musl-tools`；`cc474e1` 改名 evio-gpu.*；`d6cd8e4`/`fb0fede`/`5e88093` SetupComplete 装 evcore/evio-gpu/EvCoreExec。 |
| `easydev-org/easyvm-macos` | `main` | `c31a50b`（已推送） | macOS bake/smoke/upgrade CI。最新：`c31a50b` ehyp-smoke 写 evio-channel；`1fab9ac` 装 `musl-tools`；`b5c3525` 重建 evcore.tgz；`2e2be21` firstboot 用 evcore.kext+EVRP 取代 easyvm-agent。 |
| `easydev-org/easyvm` | `main` | `5c2fc95`（与远端一致） | 本轮未改动。 |

本地只读/禁止推送的仓库：
- `/work/tools/kc-tools-aux`（`evio` 分支 @ `dd2ec09`，仅本地开发分支，**禁止推送/PR 到 PureDarwin/kc-tools**；补丁保存于
  `/work/val-mac14-ey/nat3/kc-builder-evio.patch`）。功能：fileset BootKC 合并 kext、pageable(level 1) 符号、
  `X86_64_RELOC_SIGNED` reloc 修复、`-aux-kext/-aux-o` AuxKC 构建。

推送规则：只允许推送到 `easydev-org/*`，禁止 fork/PR/向其他仓库推送；推送时用 `TOK=$(cat /work/ghtok)`
拼 `https://x-access-token:${TOK}@github.com/...`，并走代理 `http://mihomo.infra.svc.cluster.local:7890`。

## 2. 架构与关键设计决定（已冻结，不要改）

1. evio 不替代标准 virtio：feature 位在 word-1 52..54（`EVIO_F_MANAGED/SHMEM/HOST_EVENTS`），
   `[virtio] evio_offer=true` 才 offer；原生驱动不协商时设备行为与标准 virtio 完全一致。
2. PCI 身份共用（1af4:1041/1042/1050 + 106a channel + 106b shmem），设备双模。
3. 热插拔走卷/端口层：evio-channel 控制消息 `VOLUME_ADD/REMOVE`、`PORT_ADD/REMOVE`；
   guest shim 调用 OS 原生注册 API（macOS `IOBlockStorageDevice`/`IOEthernetController` 子控制器、
   Windows NDIS port + StorPort LUN、FreeBSD GEOM/ifnet、Linux gendisk/netdev）。
4. evio-shmem v1 窗口协议已冻结（`easy-hypervisor/docs/evio-devices.md` + `shims/common/evio_shmem_abi.h`）：
   128B header + 64B desc ring(g2h/h2g) + 数据区 + credit；默认 16MiB；
   快照 ≤1GiB 才把窗口拷入 blob，更大用文件后端重建。
5. evio-blk 卷号放在 virtio-blk 请求头 `reserved`（0=默认盘，N=evio 卷 N）。**重要修复 9c581c9**：
   只有卷表非空（真的挂了 evio 卷）时才按 `reserved` 路由；否则原生驱动（如 macOS
   `AppleVirtIOBlockStorageDevice`）在 `reserved` 里写垃圾值会被误判成缺失卷返回 IOERR，
   导致 stock BootKC 启动卡 `Still waiting for root device`。
6. 设备命名面向用户用 “Easy Hypervisor” / `evio-net` / `evio-blk` / `evio-gpu`，不出现 “EasyVM”
   （旧驱动/旧目录里出现的 EasyVM 是历史遗留，新代码统一 Easy Hypervisor）。
7. 不做 hack：不做 VMM 侧内核驱动注入；macOS 不使用 OpenCore/Lilu/VirtualSMC/WhateverGreen；
   只支持 x86_64。
8. 操作约束：只在 `sandbox/evio-dev` pod 内操作；`sleep` ≤60s；`pkill` 只用精确 `-x`/`-f`；
   同一时间只跑一台 VM；`ehyp` 只从 `kubectl exec` 内运行；结束按 `/proc/*/exe` 匹配
   `easy-hypervisor/target/release/ehyp*` `kill -9`；每次 VM/文件操作后对 `/work` 下 >50MB 文件做
   `posix_fadvise(POSIX_FADV_DONTNEED)`（否则 32GiB cgroup page cache 会压满，导致 macOS 卡
   `Still waiting for root device` 或 XNU handoff 卡住）；不要测 dirty master disk，不要改原始
   `/work/cache/disk-*.raw`。

## 3. 进度（Phases A–J）

- **Phase A–F：全部完成**（细节见 `docs/evio-plan.md` 和 `/work/docs/evio-windows-macos-bake.md`）：
  Linux/Windows/macOS/FreeBSD 的 evio-channel EVRP、evio-shmem 窗口 E2E、控制面 HELLO/CAPS/
  DISPLAY_SET、EVRP 分片（4064B 上限）、guest shim 全部迁到 evio-channel。
- **Phase G（evio-blk 多卷热插拔）**：Linux/Windows/macOS/FreeBSD 全部实机验证。
  macOS: `evio_volume add ... id=2` → IOBlockStorageDriver/IOMedia 出现；remove 消失。
  Windows: add → Disk 1 → 读 payload；remove → Disk 1 消失。
- **Phase H（PORT 热插拔）**：四系统全部实机验证：
  - Linux：PORT_ADD/REMOVE → `evio-netN` 出现/消失。
  - Windows：NDIS port（`NdisMAllocatePort` + NetEventPortActivation；`\??\EvioNetCtl`
    IOCTL 0x00224400/404/408）；EVRP list 与默认网卡 ping 正常。
  - FreeBSD：PORT_ADD → `evio-net1`，remove 消失。
  - macOS：`EvioNetPort` 子控制器在父接口 en0 BSD attach 后由 poll timer 调 `ensureInterface()`；
    串口 `evio-net: PORT_UP id=1 if=en1`；`ifconfig -l` → `lo0 gif0 stf0 XHC7 en0 en1`；
    remove → `lo0 gif0 stf0 XHC7 en0`；panic 0。
- **Phase I**：`evio_stats`/STATS_REQ 往返、批量 doorbell 计数（last_batch_notifies/batch_count）、
  snapshot 持久化、Linux initramfs `gpu_dirty=1` PASS、FreeBSD GPU dirty-band
  （`framebuffer 1280x800 stride=5120 bands=50`，screen.png 清屏色）。
- **Phase J（进行中/部分阻塞）**：
  - ghcr 驱动包：`easyvm-windows:drivers-windows`（1300480 B，sha256 7b832ecc...，evcore.sys 552296 B +
    evio-gpu 1.0.20.0 + cat 55d0ea47）、`easyvm-macos:drivers-darwin`（307200 B，sha256 4b7f6d7c...，
    evcore.kext 802952 B）已刷新并回拉校验。**注意：rc=11/rc=6 等旧驱动包仍需在推送新 shim 后重新
    `bash scripts/publish-driver.sh` 类脚本刷新**（见 `/tmp/push_ghcr_artifact.py`）。
  - 单元测试：easy-vm-virtio `cargo test` 全过；easy-hypervisor-vmm **484 passed + 11 passed**。
  - Windows 实机 smoke：evio-gpu 1.0.20.0 绑定、`/set_display 1600x900` → Win32_VideoController
    1600x900、`/api/screen.png` 1600x900、登录 UI 同 boot 重排（f834b4b、450ac84）。
  - macOS 实机：evcore-only BootKC 上 PORT_ADD/REMOVE PASS；stock BootKC + 上传 GPU AuxKC 上
    `EvioGpu registered` + `/set_display 1600x900` + screen.png 1600x900 + panic 0。
  - CI 实跑结果（GitHub API 触发）：
    * easy-hypervisor `ci.yml` on `feat/evio` @ 9c581c9 → run **52380220098 completed success**。
    * easyvm-windows `ehyp-smoke-windows-11` 52353360820（旧 easy-hypervisor 带 reverse agent，
      旧盘）success；`52382260792`/`52386323274`/`52403486895` failure（见下根因）。
    * easyvm-macos `ehyp-smoke-macos14diag` 52353367041 success（旧）；52382265384 / 52386339330
      failure（同因）。
  - **Windows bake**：
    * 旧 run 52357158941（18:22Z 启动，克隆的是修复前 `b2486b2`）卡在 `bake the disk with ehyp`
      3 小时，已取消（completed cancelled），根因就是 `9c581c9` 修的 evio-blk reserved 问题。
    * run **52389654792**（21:30Z，`feat/evio` @ 9c581c9）：**completed success**，桌面启动
      （4381s，1280x800，mean 211.5），发布 `windows-11-ehyp`（22:53Z）；但 `agent_connected=false`，
      因为 pull 的 `iso-windows-11`（ghcr，发布 2026-12-04）里的 SetupComplete.cmd 早于
      evcore/evio-gpu 安装逻辑（12-25 `d6cd8e4`、12-27 `cc474e1`），guest 根本没装 evcore。
    * 已派发 `artifacts-publish`（run **52406735230**, which=iso-windows-11）成功重新发布
      `iso-windows-11`（sha256 `978f1d09dd0b19a57eb71c71d0431a4d33fa0a970ced3c32d3834b8206b5d537`，
      日志确认 `SetupComplete.cmd (3752 bytes)` 含 evcore 安装）。
    * 已用新 ISO 重新调度 `ehyp-bake-windows-11` run **52408297650**（`publish_tag=windows-11-ehyp`,
      `ehyp_ref=feat/evio`，23:27:02Z 启动）。**截至 2026-12-29 01:36Z 仍在 in_progress 的
      `bake the disk with ehyp`**（~01:30Z 左右）；等它 completed 后用
      `ehyp_ref=feat/evio` 重新 dispatch `ehyp-smoke-windows-11`（`from_tag=windows-11-ehyp`），
      预期 agent leg（EVRP /healthz）通过。
  - **macOS bake**：run **52389659749**（21:30Z，9c581c9）经 Phase A/B/C（STAGED、Setup Assistant、
    FINALIZED），**Phase D 失败**：`evio EVRP connected=False`（booted=true, agent_connected=false,
    disk_mib 13964），未发布。根因：`firstboot.sh` 把 evcore.kext 装到 `/Library/Extensions` 并跑
    `kmutil build-collection --force`，镜像缺 23J643 KDK，`kmutil` 报
    `Missing Developer Kit: ... KDK matching your build 23J643 to rebuild kernel collections`，
    AuxKC 只保留 Apple 签名的 kext（HighPoint），所以 evcore 不加载；OpenCore 注入被约束禁止。
    → macOS 的 GitHub bake/smoke 与“单次启动同时 GPU+port”都被 KDK/签名阻塞。
  - **macOS GPU+port 单次启动**：未达成，已定位并记录（见下第 5 节根因链）。

## 4. 关键文件/目录速查

- `/work/docs/evio-windows-macos-bake.md`：主记录（2199 行，按时间追加）。
- `/work/repos/easy-hypervisor/`：`feat/evio`；`target/release/ehyp` 与 `dist/ehyp` 已本地构建
  （`sh scripts/build-static.sh` 产出静态 musl 版本）。
- `/work/repos/easy-vm-virtio/`：`feat/darwin-gpu`；`shims/darwin/evcore.cpp|.h`（Evcore/EvioBlkDriver/
  EvioNetDriver/EvioNetPort/EvioGpu）、`shims/darwin/build.sh`（需要
  `DARWIN_SDK=/work/tools/sdk-src/MacOSX10.13.sdk PD_INC_DIR=/work/tools/pd-headers
  PD_SRC=/work/tools/pd-src/src/Kernel/Extensions ./build.sh`）；
  `shims/common/evio_shmem_abi.h`、`crates/virtio-core/src/evio_{ctrl,channel_dev,shmem}.rs`、
  `shims/windows/`（evcore.c、evio-blk/、evio-net/、evio-gpu/）、`shims/freebsd/evcore.c`、
  `build-ko.sh`、`shims/linux/`、`shims/linux-initramfs/`。
- `/work/val-mac14-ey/disk.raw`（当前 macOS 测试盘）+ `/work/val-mac14-ey/nat3/`（machine.toml，
  esp.img，`macos_gpu_aux_build.sh`，`build_macos_bootkc_gpu.sh`，`kernel-boot-gpu.symtab`，
  `aux_gpu4.kc`）；`/work/val-mac14-ey/BootKernelExtensions.kc`（stock BootKC，md5 83a10d82）、
  `/work/val-mac14-ey/pagesyms.symtab`。
- `/work/val-mac14-hot/boot_nogpu2.kc`（evcore-only BootKC，md5 685cbbc0，65228800 B，**稳定的
  PORT 热插拔用**）；`/work/val-mac14-hot/machine.toml`。
- `/work/val-win-blk/`（Windows 11 测试盘，machine.toml 带 evio-channel/evio-shmem，vcpus=2，
  evio-gpu 1.0.20.0）；`/work/val-win48`、`/work/val-win-g8`（旧副本）。
- `/tmp/aux_gpu9.kc`（stock BootKC 用 GPU AuxKC，含 IOMatchCategory=evcore，md5 4fed69bc）、
  `/tmp/aux_eviogpu_bootnogpu.kc`（evcore-only BootKC 用 EvioGpu-only AuxKC，org.easydev.driver.eviogpu，
  md5 dff5df41）、`/tmp/eviogpu_aux.kext`、`/tmp/gpuevcore/evcore.kext`。
- `/tmp/evrp.py`（EVRP HTTP helper：get/list/exec/vol）、`/tmp/put_evrp.py`（大文件分片上传）、
  `/tmp/win_blk_install.py`、`/tmp/evnet_win_install.py`、`/tmp/win_gpu_install3.py`、
  `/tmp/evio_volume_e2e.py`、`/tmp/evio_shmem_win_e2e.py`、`/tmp/gpu_dirty_test.py`、
  `/tmp/push_ghcr_artifact.py`。
- `/work/tools/macos14sdk/System/Library/Extensions/IOGraphicsFamily.kext`（stock v598）。
- `/work/cache/disk-darwin.raw`、`disk-freebsd.raw`（勿修改）。

## 5. 根因知识库（开发者必读）

1. **evio-blk reserved 路由回归**：`91cc3cf` 无条件把 header `reserved != 0` 当卷号；原生
   `AppleVirtIOBlockStorageDevice` 填非零 → 所有读 IOERR → stock BootKC 卡 `Still waiting for root
   device`。修复 `9c581c9`：卷表非空才启用路由，否则走默认盘（含回归测试）。**这也是旧 Windows
   bake `b2486b2` 卡死的根因**。
2. **macOS AuxKC panic（`0xffffff7f95645c88`，`OSMetaClass::allocClassWithName` ← `probeCandidates`，
   `last started kext |IONDRVSupport 598`）**：不是 EvioGpu 匹配导致，而是 BootKC 内嵌 stock
   IOGraphicsFamily 后，AuxKC 的 `IONDRVSupport` 引用的 pageable KC 版 IOGraphicsFamily 被拒绝映射
   （日志 `Refusing new kext com.apple.iokit.IOGraphicsFamily, v598.0: a loaded copy is already
   present`，然后 `deferred rematching count 1` → fault）。纯 GPU BootKC（内嵌 IOGraphicsFamily）
   即使磁盘无任何 AuxKC 也会 panic。**不要用内嵌 IOGraphicsFamily 的 BootKC**。
3. **AuxKC 不持久**：macOS 启动后 kernelmanagerd 会用“只含 Apple 签名 kext”重建 AuxKC：
   上传的 GPU AuxKC 或 EvioGpu-only AuxKC 会被 933888 B 的 HighPoint-only KC（md5 f982405f）替换；
   即使 `chflags uchg` 也会被删掉。`/Library/Extensions/eviogpu.kext` 留在盘上但不进 AuxKC。
   `kmutil create/load`、`kextload` 都因缺 23J643 KDK失败（`Missing Developer Kit`）。
4. **macOS 两条可用路径（各自单独验证过）**：
   - evcore-only BootKC（`boot_nogpu2.kc`，EVCORE_NO_GPU、无 EvioGpu personality 与
     IOGraphicsFamily 依赖）：evcore 持久，PORT_ADD/PORT_UP(en1)/PORT_REMOVE + `ifconfig -l` 通过，
     panic 0；无 GPU。
   - stock BootKC + 启动后上传 GPU AuxKC（`/tmp/aux_gpu9.kc`，key: `evcore.kext` 目录名，4 个
     personality 都加 `IOMatchCategory=evcore`）：`EvioGpu registered`，`/set_display 1600x900`，
     screen.png 1600x900，panic 0；但该次启动里 `AppleVirtIONetwork` 已占 en0，
     `IONetworkStack` 报 `interface name en0 is unavailable`（33 次），EvioNetDriver 的接口无法
     命名，`PORT_UP/en1` 不出现；且下次启动 AuxKC 又被替换。**单次启动同时 GPU+port 未达成**。
   - 曾尝试 EvioNetDriver `configureInterface` 设 `IOInterfaceUnit=1`/setName("en1")：
     编译能过，但带新符号的 evcore 从 AuxKC 没加载（无任何 evcore 日志），已回退到 `11f7efe`。
5. **macOS 打大文件**：`d_write_file` 可以写 ~2.4MB 文件但 EVRP 请求要分片；用 `/put` 30000 字符
   base64 分片写 `/private/tmp/xxx`，再 `/exec` `cat`/`base64 -D` 组装并 `md5` 校验。
6. **macOS 关机**：要 guest 内 `shutdown -h now` 并等 `IOPlatformHaltRestartAction`、APFS 全部
   `apfs_vfsop_unmount:3580`，否则直接 `kill -9 ehyp` 会触发 APFS 快照回滚/丢文件。
7. **cgroup page cache**：`/sys/fs/cgroup/memory.max`=32GiB，file cache 满载会让 macOS 卡启动；
   每次操作前后对 `/work` 下 >50MB 文件 `posix_fadvise(DONTNEED)`；`memory.reclaim` 是只读的。
8. **smoke/bake agent leg**：feat/evio 上 `--agent-listen` 是 no-op（reverse agent 移除），`agent`
   `/healthz` 走 evio-channel EVRP；所以 machine config 必须有 `[virtio.evio-channel] enabled=true
   listen="evrp:"`（已修到 `ehyp-smoke` 两个 action：`EHYP_EVIO=1`），且**磁盘必须真的装了
   evcore/EVRP**（旧 published `windows-11-ehyp`/`macos-14-ehyp` 磁盘没有 evcore，或旧
   `iso-windows-11` 的 SetupComplete 没 evcore 安装逻辑，都会导致 agent leg 超时）。
9. **Windows evio-gpu 同 boot 重排**：`CommitVidPn` 首次 resize 后曾清零 want_w/want_h，Windows
   热插拔脉冲后二次提交会把模式钉回 1024x768 → 已改 sticky（f834b4b）；被回退的方案：强制 resize
   到 want、拒绝非匹配 CommitVidPn、重建 mode set、IsSupportedVidPn 拒绝（都会循环）。
10. **Windows 启动/`/exec`**：HPET 用 `KeQueryPerformanceCounter` 而非 `KeStallExecutionProcessor`；
    PCI 配置 256B 缓存；EvCoreExec 服务（evcore_exec.exe，auto-start）承载 `/exec`；setupcomplete 在
    `C:\Windows\Temp\easyvm-evcore.log` 且 POST 到 share 的 `guest-setupcomplete.log`。
11. **FreeBSD**：必须 `-DVIMAGE=1 -mcmodel=kernel -mno-sse -mno-mmx -msoft-float` 编译模块；evcore 认领
    transitional `0x1000` net id 避免 `vtnet` 抢绑；root 用 `/dev/evio-blk0p2`。
12. **kc-builder（本地 kc-tools-aux）**：构建 stock BootKC + GPU AuxKC 的命令：
    ```
    KEXT=/tmp/xxx/evcore.kext  (目录名必须 evcore.kext，Info.plist 加 IOMatchCategory=evcore)
    PAGE_SYMTAB=/work/val-mac14-ey/pagesyms.symtab
    BOOT_SYMTAB=/work/val-mac14-ey/nat3/kernel-boot-gpu.symtab
    OUT=/tmp/aux.kc /work/val-mac14-ey/nat3/macos_gpu_aux_build.sh
    ```
    预期 `2689 pointers chained, 544 this collection, 2064 boot KC, 81 pageable, 0 unresolvable`。
    evcore-only BootKC 构建：`EVCORE_NO_GPU=1` 编 evcore.cpp（或复用 `/tmp/evcore_nogpu`），
    `macho2kext.py` 转 kext，去掉 EvioGpu personality 与 Info.plist 的 `com.apple.iokit.IOGraphicsFamily`
    依赖，然后 `kc-builder -kernel /work/val-mac14-ey/BootKernelExtensions.kc -o OUT
    -symtab /work/val-mac14-ey/nat3/kernel-boot-gpu.symtab -kext <kext>`。产物已存
    `/work/val-mac14-hot/boot_nogpu2.kc`。

## 6. 立即下一步

1. **轮询 Windows bake run 52408297650**（用新 `iso-windows-11`，含 evcore SetupComplete）：
   ```
   export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=http://mihomo.infra.svc.cluster.local:7890
   TOK=$(cat /work/ghtok)
   curl -s -H "Authorization: Bearer $TOK" \
     https://api.github.com/repos/easydev-org/easyvm-windows/actions/runs/52408297650
   ```
   completed 后看 jobs/artifacts 里的 `state.json` 是否 `agent_connected: true`。若是，立即重新
   dispatch `ehyp-smoke-windows-11`（workflow 458594008，`{"ref":"main","inputs":{"from_tag":"windows-11-ehyp","ehyp_ref":"feat/evio"}}`），
   等 completed 并记录到 `/work/docs/evio-windows-macos-bake.md`。
2. **若 Windows bake 仍 agent_connected=false**：拉 artifact `ehyp-bake-windows-11` 看 console/
   guest-setupcomplete.log；检查 SetupComplete 里 `sc.exe create evcore start= demand` 是否需要在
   boot 时启动（可能需要 `sc start evcore` 或 start= boot/system），或 `bcdedit testsigning` 是否
   生效；必要时在 `scripts/strip-anykey.py` 修改后重新 `artifacts-publish which=iso-windows-11`。
3. **macOS Phase J**：已明确被 23J643 KDK 阻塞（kmutil 不能重建含未签名 evcore 的 AuxKC）。
   可选项：(a) 获取/mount 对应 KDK 后再跑 bake；(b) 在 CI runner 上用本地 kc-tools 工具链把 evcore
   打进 BootKC（需要把 kc-tools 构建产物上传到 runner）——但注意约束禁止 OpenCore 等 hack，需先
   与用户确认方案；(c) 继续用已验证的 evcore-only BootKC 本地路径（ESP 放 `boot_nogpu2.kc`），
   并把 macOS bake 的 EVRP 检查标注为 KDK 阻塞。**不要**用内嵌 IOGraphicsFamily 的 BootKC。
4. **ghcr 驱动包**：若之后改了 Windows/macOS shim，记得重新生成签名包并刷新
   `easydev-org/easyvm-windows:drivers-windows` / `easydev-org/easyvm-macos:drivers-darwin`
   （参考 `/tmp/win_gpu_install3.py`、`/tmp/push_ghcr_artifact.py` 以及
   `/work/docs/evio-windows-macos-bake.md` 里 “Phase I batch doorbell + host STATS + Phase J ghcr
   bundles refreshed” 段落）。当前 `evio-gpu 1.0.20.0` 已在 drivers-windows 里。
5. **清理/资源**：pod 内 `/work` 约 965G 可用（72% 使用）；`/work` 中 >50MB 文件每次操作后做
   fadvise；当前无遗留 ehyp 进程（如有 `/work/c9-win*` 的 ehyp，那是其他会话的，不要杀）。
   后台曾有一个轮询 52408297650 的 shell 在跑（可忽略/等通知）。
6. **测试/回归**：`cd /work/repos/easy-hypervisor && cargo test -p easy-hypervisor-vmm`（期望 484+11）；
   `cd /work/repos/easy-vm-virtio && cargo test`；改 easy-hypervisor 后跑 `sh scripts/build-static.sh`
   更新 `target/release/ehyp`（本地实机验证用 `target/release/ehyp`）。

## 7. 已知风险与注意事项

- 不要修改/删除原始 `/work/cache/disk-*.raw`；测试盘都从副本开始。
- 不要向 `easydev-org` 之外推分支/建 PR/fork；`kc-tools-aux` 的 `evio` 分支只留在本地。
- 不要在 pod 内同时跑多台 VM；单台 macOS 需 12GiB（bake 用 12GiB/4vCPU，本地 nat3 用 4GiB/1vCPU），
  注意 cgroup 32GiB 限制 + page cache。
- 长时间 `kubectl exec` 超时会在远端遗留循环 shell/脚本，事后 `ps -ef` 检查清理（只杀自己启动的）。
- `timeout` 100-600s 的 `kubectl exec` 可用；`sleep` 每次 ≤60s。
- `/work/repos/easy-hypervisor/target/release/ehyp` 是本地构建产物（`9c581c9` 修复后已在 19:26Z 重建），
  实机验证请用它（或 `dist/ehyp` 静态版）。
- 本文件位于 `easy-hypervisor/docs/Develop.md`（`feat/evio` 分支）；更细的历史记录在 pod 内 `/work/docs/evio-windows-macos-bake.md`。

## 8. 当前快照（2026-12-29 01:36Z）

- 所有 5 个仓库工作区干净，HEAD 均已推送到 easydev-org（见第 1 节表格）。
- `easyvm-windows` bake run **52408297650** 仍在 `in_progress`（`bake the disk with ehyp`，
  23:27:08Z 启动），用的就是刚 republish 的 `iso-windows-11`（sha256 978f1d09...，含 evcore SetupComplete）。
  开发时先查它的最终状态和 `state.json` 里的 `agent_connected`。
- 无本地遗留 ehyp 进程；`/work` 可用约 965G；`docs/Develop.md` + `/work/docs/evio-windows-macos-bake.md`
  是最新记录。

## 9. 磁盘 / 介质从哪里下载

所有磁盘和安装介质都以 **OCI artifact / tar（多为 zstd 压缩的 sparse raw）** 发布在 GHCR，
命名空间 `ghcr.io/easydev-org/<repo>:<tag>`。私有包需要 token（`packages:read`；pod 内就是
`TOK=$(cat /work/ghtok)`），并走代理 `http://mihomo.infra.svc.cluster.local:7890`。

### 9.1 推荐下载方式（可断点续传）

每个 repo 自带 `.github/pull-artifact.sh`（用 Range 续传，比 `oras pull` 稳定）：

```sh
export GITHUB_TOKEN=$(cat /work/ghtok)
export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=$https_proxy
cd /work/repos/easyvm-windows           # 或 easyvm-macos
bash .github/pull-artifact.sh ghcr.io easydev-org/easyvm-windows <tag> /tmp/out.tar 8
# 若 tag 是 zstd 压缩的 raw 盘（*.raw.zst）：
zstd -d --sparse -f /tmp/out.tar -o /tmp/disk.raw && rm -f /tmp/out.tar
# 若 tag 是 tar（如 drivers-windows/drivers-darwin 或若干 ISO）：
make -C /tmp -f /dev/null; mkdir -p /tmp/x && tar -xf /tmp/out.tar -C /tmp/x
```

等价的手工方式（`oras` 不支持续传，仅小文件方便）：

```sh
oras pull ghcr.io/easydev-org/easyvm-windows:<tag> -o /tmp/out
```

### 9.2 已发布的 tag 一览（2026-12-29 查询 GHCR API）

`easydev-org/easyvm-windows`：
| tag | 更新 | 内容 |
|---|---|---|
| `windows-11` | 2026-12-04 | 已装 viostor 的 Windows 11 raw 盘（zst，压缩 ~10.1 GiB / 解压 128 GiB，smoke 默认盘） |
| `windows-11-ehyp` | 2026-12-28 22:53Z | **最新 ehyp bake 产物**（`feat/evio@9c581c9`，桌面已起；但当时用的旧 ISO 无 evcore——等 run 52408297650 刷新后才是含 evcore/EVRP 的版本） |
| `windows-10` / `windows-ltsc` / `windows-server2025` / `windows-tiny11*` | 2026-12-04/05/09 | 各家族测试盘 |
| `iso-windows-11` | 2026-12-28 23:21Z | **已重新发布**，内含新版 SetupComplete.cmd（3752 B，装 evcore.sys/evio-gpu/EvCoreExec），sha256 `978f1d09...` |
| `iso-windows-10` / `iso-win11iot-ltsc` / `iso-tiny11*` / `iso-server2025` | 旧 | 安装 ISO |
| `answer-windows-11` 等 | 旧 | Autounattend 应答 ISO |
| `drivers-windows` | 2026-12-28 16:16Z | 驱动包 tar：evcore.sys(552296B) + evcore_exec.exe + evio-gpu.sys/inf/cat(1.0.20.0) + ca.pem + leaf.pem |
| `windows-*-ehyp-regress` / `windows-*-ehyp` | 12-21/22 | 旧 ehyp 回归盘 |

`easydev-org/easyvm-macos`：
| tag | 更新 | 内容 |
|---|---|---|
| `macos14-slim` | 2026-12-22 | macOS 14 slim raw 盘（zst，压缩 ~9.7–10.2 GiB，解压 128 GiB），**本地 val-mac14-ey 的基础盘** |
| `macos-14-ehyp` | 2026-12-21 14:16Z | ehyp bake 盘（qemu 时代产物，无 evcore；新 bake 如果成功会刷新它） |
| `macos15-from14-ehyp` / `macos26-from14-ehyp` | 12-21 | 15/26 升级产物 |
| `macos15-slim` / `macos26-slim` | 2026-12-22 | 15/26 slim 盘 |
| `macos-firmware-15-boot` / `-rom` / `-vars` | 2026-12-01/08 | OpenCore `boot.img` / `macos.rom` / `macos.vars` |
| `macos-recovery-sonoma` / `sequoia` / `tahoe` | 2026-12-04 | Apple Recovery DMG（bake 安装用） |
| `drivers-darwin` | 2026-12-28 14:37Z | 驱动包 tar：`evcore.tgz`（evcore.kext 802952 B）+ `evcore-evrp-runner` |

`easydev-org/easyvm`：daemon / 工具镜像 `latest`、`v0.0.5-rc*`、git-sha tag 若干（2026-12-05 前）。

pod 内已有本地副本（无需再下载，除非要干净基础盘）：
- `/work/val-win-blk/disk.raw`（Windows 11 + evio-blk/evio-gpu 1.0.20.0，已装 evcore.sys），
  `/work/val-win48/disk.raw`、`/work/val-win-g8/disk.raw`（旧副本）
- `/work/val-mac14-ey/disk.raw`（macOS 14，当前测试盘；`/work/macos14/` 已删除，需要干净盘时从
  `macos14-slim` 或 `/work/cache/disk-darwin.raw` 取）
- 安装介质：`/work/media/windows-evio.iso`、`/work/assets/boot.img`、`/work/assets/macos.rom`、`/work/assets/macos.vars`、`/work/assets/recovery.dmg`
- 固件：`/usr/share/OVMF/OVMF_CODE_4M.fd`、`OVMF_VARS_4M.fd`

注意：`ghcr.io` 的 tag 更新后本地旧副本不会自动变；要验证最新 bake 的产物必须重新 pull。
