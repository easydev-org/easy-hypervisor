# 用 ghactrl 启动一个 GitHub Actions runner 并实时连进去执行命令

`ghactrl` 让你把一个 GitHub Actions job **变成一台可交互的远程 shell**：job 在 GitHub-hosted
runner（macos-26-intel / ubuntu-26.04 / ubuntu-26.04-arm / windows-latest …）上启动一个 agent，
agent 通过自托管 relay 拨回，你用本机 `ghactrl-cli` 以 operator 身份连进去，实时敲命令、看输出。

所有命令都已在本仓库验证过（2026-12-30）。

---

## 0. 一次性准备

### 0.1 拿到 relay 地址和 operator key

- relay 地址：`https://relay.fenjin.org`（HTTP API）/ `wss://relay.fenjin.org/ws`（agent/operator 用）
- operator key：向维护者要（32 位左右字符串）。本 Zone 里已放在
  `~/.config/ghactrl/key`（`chmod 600`）。`ghactrl-cli` 在未设 `GHACTRL_OPERATOR_KEY` 时会读这个文件。

验证 relay 和 key：

```bash
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
export NO_PROXY=relay.fenjin.org
curl -sS -H "Authorization: Bearer $(cat ~/.config/ghactrl/key)" https://relay.fenjin.org/agents
# 期望：{"agents":[...]}（没有在线 runner 时是 {"agents":[]}）
```

> ⚠️ 访问 `relay.fenjin.org` 要**绕过 HTTP 代理**（`unset ...PROXY` + `NO_PROXY=relay.fenjin.org`），
> 否则会 TLS/连接超时。访问 GitHub API 仍走代理 `http://mihomo.infra.svc.cluster.local:7890`。

### 0.2 拿到 ghactrl-cli

本 Zone 已有：`~/work/ghactrl-bin/ghactrl-cli-linux-amd64`（v0.6.0）。
重新下载（可选）：

```bash
export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=$https_proxy
gh release download v0.6.0 -R easydev-org/ghactrl -p 'ghactrl-cli-linux-amd64' -D ~/work/ghactrl-bin
chmod +x ~/work/ghactrl-bin/ghactrl-cli-linux-amd64
```

可以放一个别名：`alias ghactrl-cli=~/work/ghactrl-bin/ghactrl-cli-linux-amd64`。

### 0.3 配置 CLI（`~/.config/ghactrl/config`）

```bash
CLI=~/work/ghactrl-bin/ghactrl-cli-linux-amd64
$CLI config set server https://relay.fenjin.org
$CLI config set github_token "$(gh auth token)"   # 需要 repo/workflow 权限，用来 dispatch workflow
$CLI config set name silver
```

加一个「目标别名」（一条命令就能 dispatch 到某 repo/分支/runner 标签）：

```bash
# 在 macos-26-intel 上开 console
$CLI target add mac26 --repo easydev-org/easy-hypervisor --workflow dev-console.yml \
  --ref feat/aarch64 --os macos-26-intel
# 也可以加 linux 的：
$CLI target add linux --repo easydev-org/easy-hypervisor --workflow dev-console.yml \
  --ref feat/aarch64 --os ubuntu-26.04
$CLI target ls
```

---

## 1. 仓库里需要有的 workflow：`dev-console.yml`

`ghactrl` 的 agent 由 job 里的 `easydev-org/ghactrl/action@main` 启动，所以仓库必须有一个
`workflow_dispatch` 的 workflow 调用它。本仓库已有 `.github/workflows/dev-console.yml`
（`feat/aarch64` 分支）：

```yaml
on:
  workflow_dispatch:
    inputs:
      os:      { description: "runner label", default: ubuntu-24.04 }
      jobname: { required: true }   # console 名（也是 operator --job 用的名字）
      secret:  { required: true }   # ghactrl-cli dispatch 自动生成的一次性密钥
      server:  { required: true }   # wss://relay.fenjin.org/ws
jobs:
  console:
    runs-on: ${{ github.event.inputs.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: easydev-org/ghactrl/action@main
        with:
          release: v0.6.0          # 必须 >= v0.6.0（action@main 会传 -max-downtime/-max-runtime）
          max-seconds: "10500"
```

要点（踩过的坑）：

- **`release` 必须是 v0.6.0（或更新）**：当前 `action@main` 会给 agent 传 `-max-downtime` /
  `-max-runtime`，v0.0.8 的 agent 不认识这些参数，console 一启动就退出（`flag provided but not
  defined: -max-downtime`）。本仓库已把 `dev-console.yml` 的 release 从 v0.0.8 升到 v0.6.0
  （commit `2219efa`）。
- `secret` 由 `ghactrl-cli dispatch` 通过 relay 的 `/secret` 现场签发，一次性、约 10 分钟过期；
  **不要**把 operator key 或 secret 写进 workflow 文件。
- `os` 输入就是 runner 标签：`ubuntu-26.04`、`ubuntu-26.04-arm`、`macos-26-intel`、`windows-latest` 等。
  注意 `macos-15-intel` 的 HVF 返回 `HV_DENIED`，且所有 hosted macOS runner 本身是 VM（`kern.hv_vmm_present=1`）。
- 如果别的仓库/分支没有这个文件，把 `dev-console.yml` 复制过去并推到该分支即可。

---

## 2. 启动一个可控 runner（console）

```bash
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
export NO_PROXY=relay.fenjin.org
CLI=~/work/ghactrl-bin/ghactrl-cli-linux-amd64
$CLI dispatch --job my-console --user silver --target mac26
```

输出类似：

```
secret=0438eae2... (一次性)
addr=wss://relay.fenjin.org/ws
expires=1798620638
dispatched easydev-org/easy-hypervisor dev-console.yml as job "my-console"
```

也可以用 `--repo/--workflow/--ref/--os` 不依赖 target：

```bash
$CLI dispatch --job my-console --user silver \
  --repo easydev-org/easy-hypervisor --workflow dev-console.yml --ref feat/aarch64 --os ubuntu-26.04
```

`jobname` 必须唯一（同一个名字的旧 job 可能还在跑，容易混淆，建议 `日期-用途` 或直接换名字）。
dispatch 之后 GitHub 会排队/分配 runner，agent 启动后自动注册到 relay：

```bash
$CLI ps
# JOBNAME      STATE     RUNNER   USER
# my-console   running
```

查看 GitHub 上的 run/job（走代理）：

```bash
export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=$https_proxy
gh run list --workflow=dev-console.yml -L 5
gh api repos/easydev-org/easy-hypervisor/actions/runs/<run_id>/jobs \
  --jq '.jobs[] | "\(.id) \(.name) \(.status) \(.conclusion)"'
```

---

## 3. 连进去执行命令（operator）

### 3.1 一次性命令：`operator --exec`

```bash
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
export NO_PROXY=relay.fenjin.org
$CLI operator --job my-console --exec 'sw_vers; uname -m; whoami; sysctl -n kern.hv_vmm_present'
```

> 刚 dispatch 时 agent 可能还没注册，会报 `no agent in job: context deadline exceeded`——等几秒重试
> （一般 10 秒左右就绪）。

### 3.2 长命令 / 后台任务：`run` + `task`

`operator --exec` 是同步的（命令不结束就等着）。如果命令可能卡死/很慢，用异步 `run`：

```bash
$CLI run --job my-console --line 'sleep 60; uname -a'        # 立刻返回 task id，如 j4
$CLI task ls --job my-console                                # 列出所有 task 与状态
$CLI task logs --job my-console --id j4                      # 看输出
$CLI task get  --job my-console --id j4                      # 看状态/exit code
$CLI task kill --job my-console --id j4                      # 杀掉
$CLI run --job my-console --line 'echo hi' --wait            # 等它结束并跟输出
$CLI run --job my-console --line 'pwd' --cwd /Users/runner   # 指定工作目录（默认可能不存在）
```

脚本文件也行：`$CLI run --job my-console --file script.sh --lang bash --wait`。

### 3.3 传文件 / 读文件（小技巧）

agent 上没有 operator 的直接文件 API，常用做法是把文件 base64 编码塞进命令：

```bash
B64=$(base64 -w0 local.file)
$CLI operator --job my-console --exec "echo $B64 | base64 -D > /Users/runner/local.file"
```

读回来：`$CLI operator --job my-console --exec 'base64 < /Users/runner/out.txt' | base64 -d > out.txt`。
注意 macOS 上 `base64` 解码参数是 `-D`（Linux 是 `-d`），且别用你本地 shell 的 `$HOME`/`$PWD`
（它们在本地展开，agent 上的路径要用绝对路径，比如 `/Users/runner` 或 `/home/runner`）。

### 3.4 关闭 console

console 的 job 有 `max-seconds: 10500`（~3 小时）和 `timeout-minutes: 180` 上限；要提前结束：

```bash
export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=$https_proxy
gh run cancel <run_id>
# 或者让 agent 自己退出：$CLI operator --job my-console --exec 'exit'（视版本而定）
```

---

## 4. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `no agent in job: context deadline exceeded` | agent 还没连上（dispatch 后等几秒），或 job 已经结束/被 cancel（`$CLI ps` 里没有这个 jobname）。 |
| `operator --exec` 卡住很久 | 命令本身在跑（比如 HVF 的 `hv_vcpu_run` 会把整个 runner VM 打死——见下）。换异步 `run`/自己加 `timeout`。 |
| console 一启动就 `exit code 2` / `flag provided but not defined: -max-downtime` | `dev-console.yml` 里 ghactrl action release 太旧（v0.0.8）；改 `release: v0.6.0`。 |
| `gh workflow run dev-console.yml` 返回 404 | workflow 文件刚 push 还没被 GitHub 索引；`workflow_dispatch` 需要 workflow 在默认分支或通过 API 指定 ref。等几秒重试；本仓库已用 `feat/aarch64` 上的 `dev-console.yml`。 |
| `bads_body: starting the command: fork/exec /bin/sh` | 在 Windows runner 上 agent 的默认 shell 不可用；或 `--cwd` 指向了不存在的目录。 |
| 在 `macos-26-intel` 上跑 HVF 后 agent 失联、`/agents` 里消失、job 永远 in_progress | 该 runner 本身是 VM（`kern.hv_vmm_present=1`），HVF 执行 guest vCPU 会卡死/打死 runner VM；这是平台限制，见 `Develop.md` 2026-12-30 07:55 条目。 |

---

## 5. 快速检查清单

```bash
# 1) relay + key
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; export NO_PROXY=relay.fenjin.org
curl -sS -H "Authorization: Bearer $(cat ~/.config/ghactrl/key)" https://relay.fenjin.org/agents
# 2) CLI 配置
CLI=~/work/ghactrl-bin/ghactrl-cli-linux-amd64
$CLI target ls
# 3) 启动 console（10 秒后）
$CLI dispatch --job guide-$(date +%H%M) --user silver --target mac26
$CLI ps
# 4) 连进去
$CLI operator --job guide-<HHMM> --exec 'sw_vers; uname -m'
```

