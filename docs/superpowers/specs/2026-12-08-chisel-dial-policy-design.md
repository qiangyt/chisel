# chisel fork：client 侧目标白名单（dial policy）设计

- 日期：2026-12-08
- 状态：brainstorming 定稿 → 三路独立审查（安全覆盖 / 构建发布 / 配置测试）修订完毕，待用户审阅
- 流程：superpowers（brainstorming → 本设计 → writing-plans）；实施前用户已指示“修复后用 subagent 实施”；未经用户当场同意不 commit、不 push、不发布产物
- 上游基线：jpillora/chisel `v1.12.0` = commit `fe4f4fe7e6a849b4aa6d1b8ee47037e16033f42a`（MIT）
- fork 仓：workspace submodule `/data1/tangka-workspace/chisel`（当前 checkout 在上游 master `5ee6c74`/v1.13.0），`origin = git@github.com:qiangyt/chisel.git`；实施自 tag `v1.12.0` 拉本地分支 `wx/v1.12.0`

## 1. 背景与威胁模型

kailash 隧道拓扑：用户机上的 tunnel-client（chisel client）向 chisel server 注册 `R:0.0.0.0:<socks-port>:socks`；kailash engine（server 侧）经 SOCKS 发起 CONNECT；**实际目标拨号发生在用户机上**（chisel client 进程内）。

威胁：kailash/chisel server 被攻破或恶意管理员 → 借用户机的网络位置拨任意目标。上游 v1.12.0 对 client 侧目标连接没有本地限制。

本 fork 在 chisel client 进程内做**本地目标白名单**（实际 IP + 可选端口、fail-closed）。server 侧任何管控对“server 被攻破”无效；协议上也不接受 server 读取/推送策略。策略信息不进任何线上消息；回给 server 的错误文本保持通用（`access denied` 等），不泄露白名单条目、本机接口清单或策略内容。

## 2. 目标与非目标

**目标**：client 对远端请求触发的全部目标连接（普通 reverse TCP、SOCKS CONNECT、reverse UDP）先做本地白名单检查；检查对象是实际要连接的 IP（含可选端口）；策略只来自本机 CLI/env、启动时生效、重启生效；配置面通用；未启用 = 上游原行为；server 二进制行为与上游完全一致；六平台产物在 Linux 交叉编译 + SHA-256 + GitHub Release 稳定 URL；新增测试 + 上游全量 + race 全绿。

**非目标**：不改 server（验收含 `git diff v1.12.0 -- server/` 为空）；不改 wire protocol；不做 tunnel-client 本体/安装包/防火墙/自动更新；不做热更新；不实现 docs/18 端口自动分配；不动 kailash 现有消费方（仍用官方 1.12.0，切换属下游提案）。

## 3. 上游源码调研结论（v1.12.0 @ fe4f4fe）

### 3.1 目标连接路径全量清单

| # | 路径 | 代码位置 | 现状 |
|---|---|---|---|
| 1 | 普通 reverse TCP 目标 | `share/tunnel/tunnel_out_ssh.go:66-67` | 局部 `net.Dialer` 拨 `hostPort`；拨号在 `ch.Accept()` 之前，失败转 SSH reject |
| 2 | 内部 SOCKS CONNECT | `share/tunnel/tunnel.go:67`（`socks5.New(&socks5.Config{Logger})`） | 默认 `DNSResolver`（`ResolveIPAddr` 单 IP）、默认 `PermitAll`（CONNECT/BIND 放行，ASSOCIATE/BIND 实现均为 TODO→`commandNotSupported`）、默认裸 `net.Dial` |
| 3 | reverse UDP | `share/tunnel/tunnel_out_ssh_udp.go:143`（`udpConns.dial`） | 裸 `net.Dial("udp")`，首包触发；channel 在 `tunnel_out_ssh.go:75` 先 Accept |
| 4 | 控制连接 | `client/client_connect.go:89-103` | `websocket.Dialer.NetDialContext = client.Config.DialContext`，与目标拨号独立 |
| 5 | server 侧出口（普通转发目标、`--backend`、ACME） | `server/` 包 | server 进程内；不改 |
| 6 | SSH channel 入口 | `share/tunnel/tunnel_out_ssh.go:29-41` | 不校验 `ChannelType()`，`ExtraData()` 即目标串；v1.12.0 全部 channel 汇入唯一的 `handleSSHChannel`（安全审查已核实） |

**升级注意（来自安全审查）**：上游 master/v1.13.0 新增 `udpsocks` remote（`socks-udp-v1` channel，`share/tunnel/socks_udp.go` 直连 `WriteToUDP`，无 Dial/Resolver 可注入）。本 fork 基于 v1.12.0 不受影响，但**任何上游版本合并必须重做出口清单审计**（§10），升级时策略模式须拒绝 `r.UDPSocks`。

### 3.2 对设计起决定作用的事实

1. `client.Config.DialContext` 只作用控制连接——只包它等于三条目标路径全漏。
2. reverse remote 的目标连接在 client；非 reverse/stdio 的在 server → 策略模式只允许 reverse remotes。
3. `--proxy` 只影响控制连接；策略模式在**解析 proxy URL 之前**拒绝它（避免 parse error 带回原始 URL 进日志）。
4. SOCKS 的 server 侧 ACL 只查 `"socks"` token；实际 CONNECT 目标须在 client 侧注入。
5. UDP 回程 `WriteToUDP(p.Src)`（`tunnel_in_proxy_udp.go:138-142`）在**发起** UDP remote 的一侧（reverse-only 下是 server）——不涉及。
6. client 控制连接不读 `HTTP_PROXY` 等环境代理。
7. 普通 TCP 解析走 `net.Dialer`（多地址+双栈竞争）；SOCKS 默认 `ResolveIPAddr` 单 IP——统一组件必须自控解析。
8. go-socks5 `Resolver.Resolve` 只返回**一个** `net.IP`，且每请求从 `context.Background()` 开始、无 `ServeConnContext`——多候选与取消语义须用“每请求不可变拨号计划放 context”解决（§4）。
9. UDP 若在首包后才拒绝并 `return err` 关闭 channel：对端 `udpListener.outbound` 只在整条 SSH 断开时清除（`tunnel_in_proxy_udp.go:185-191`），会陷入对已关闭 channel 的 EOF 循环——拒绝必须发生在 Accept 之前（§4）。
10. `netip.Prefix.Contains` 对带 zone 的 IP 恒 false、v4-mapped 不匹配 v4 prefix → 匹配前必须 Unmap+剥 zone；但 zone 同时决定 socket 出接口（`ipToSockaddrInet6` 的 ZoneId），裸剥 zone 匹配会让 `fe80::1%eth0`（本机）放行 `[fe80::1%eth1]`（可能是别的机器）→ link-local/zone 目标策略模式直接拒绝（§5.6）。
11. 未指定地址 `0.0.0.0`/`::` 作为拨号目标会被 OS 当本机处理（部分平台 dial 前转成本机地址）→ 候选含未指定地址直接拒绝。
12. 上游 `client.Start` 日志用 `c.proxyURL.String()` 明文打印含密码的代理 URL（`net/url` 只有 `Redacted()` 会脱敏）→ fork 改用 `Redacted()`（一处、上游可接受的修复）。

## 4. 设计总览

新增 `share/dialpolicy` 包：一个“解析—检查—连接”一体化组件。策略启用时，普通 reverse TCP、SOCKS CONNECT、reverse UDP 使用同一个不可变策略对象；每次请求生成一个只读**拨号计划**（安全目标、端口、已允许的字面 IP 候选、总 deadline）。

```
目标请求（host:port）
  → 解析目标：host 拆分、端口必须 1-65535 数字；IP 字面量/hostname
  → LookupHost(host) 全部结果            ← 单次解析；失败/空/带 zone/未指定地址 → 拒绝
  → 逐 IP Unmap 后与白名单比对（地址 + 端口）
  → 生成只含允许字面 IP 的不可变计划      ← 不再解析原 hostname（防 rebinding/TOCTOU）
  → 只拨计划中的地址，共用请求 ctx 与总 deadline；成功后核对 RemoteAddr
```

- 策略对象在 `NewClient` 构建并放进 client 侧 `tunnel.Config` 新字段（`*dialpolicy.Policy`，server 侧恒 nil）。
- **普通 TCP**：`handleSSHChannel` 在 `ch.Accept()` 前生成计划并按计划拨号；策略拒绝 → `ch.Reject(ssh.Prohibited, "access denied")`（与上游 ACL 拒绝同文案），详细原因只写本地日志。
- **reverse UDP**：入口在 `ch.Accept()` 前完成解析+过滤生成计划。**被拒绝的 UDP 目标：SSH channel 照常 Accept，后续数据报只被解码后丢弃——目标零接触（不解析、不拨号、不发数据报），控制会话不受影响**（不 reject 的原因见 §12 决策 21：上游 server 把 OpenChannel 拒绝当作会话级致命错误，reject 会拖垮整条 SSH）；允许 → 计划传给 `udpHandler`，每个新 flow 先用 `RefreshPlan` 刷新计划（见下）再按计划拨字面 IP。DNS 与拨号不持 `udpConns` 锁；ctx 从 `handleSSHChannel` 传入。**单个 flow 的刷新或拨号失败只丢当前这一个数据报、不关 channel**，后续数据报在同一 channel 上重试（`Policy.DialPlan` 已记拒绝日志）。
- **`RefreshPlan`（长寿命 UDP channel 的每-flow 刷新）**：UDP channel 可能存活远超单个计划的预算，每个新 flow 复用该 channel 目标的旧计划做一次刷新：只接受旧计划里已解析并授权过的字面 IP（**不做 DNS**、不新增候选），但按当前策略与本机当前接口集合重新过滤（已撤回的候选被删、新出现的地址不加入），并生成**全新的每-flow deadline**（旧预算耗尽不产生永久拒绝的死状态）；刷新后候选为空或旧计划无效一律拒绝（fail-closed）。
- **SOCKS CONNECT**：策略模式下**每个 SSH channel 一个 `socks5.Server`**（闭包捕获该 channel 的 SSH ctx）；未启用策略仍用上游单例。
  - `Resolver`：一次解析全部地址、过滤，把**本请求不可变计划**放进返回的 context；返回第一个允许 IP 仅为满足 go-socks5 API；
  - `Rules`：只放行 CONNECT（BIND/ASSOCIATE → `ruleFailure`）；保留请求 context；IP 字面量请求在此生成计划；
  - `Dial`：只从本请求 context 取计划、逐个拨字面 IP；无计划/目标不符/候选空 → 拒绝；不做第二次 DNS、不用全局 map（防并发串单）；
  - go-socks5 内部 Logger 置 `io.Discard`（策略日志统一走 dialpolicy，防其原始日志绕过脱敏）；DNS+全部候选共用一个总 deadline。依赖从 `context.Background()` 开始且无 `ServeConnContext`：单个 channel 提前关闭不能立即取消进行中的 DNS/拨号，只能由总 deadline 限制——文档与测试按此如实表述。
- **启动约束**（`NewClient` 校验，返回 error → CLI `log.Fatal` 非零退出）：所有 remote 必须 reverse；禁止 stdio；禁止非空 `--proxy`（在 `url.Parse` 之前）。
- 控制连接不经策略；策略不进 `settings.Config`/SSH config/任何线上消息。
- **日志脱敏**：deny 日志的原始目标串一律 `%q` 转义 + 截断（防恶意 server 借目标串反射 AUTH 凭证/伪造换行）；`client.Start` 的 proxy URL 改 `Redacted()`；dialpolicy 所有日志不含 AUTH/密码。

## 5. 配置契约（对外）

### 5.1 flag / env

- **`DialAllow []string` 字段加在 `chclient.Config`**（`opts:"name=dial-allow,short=-"` + help）——`clientOptions` 内嵌 `Config` 自动获得 CLI flag，库调用者（直接 `NewClient`）也能配置；已核实 opts v1.8.1 原生支持重复 `[]string` flag：逐次 append、保序、**不按逗号拆分**、空串也 append。
- **env `CHISEL_DIAL_ALLOW`**：逗号分隔，条目语法同 flag；**只在 CLI 层（main.go 的 client run 路径）读取**——`len(Config.DialAllow)==0` 时 `os.LookupEnv` 读取（不用 `settings.Env`——它无法区分未设置与空串）。`NewClient` 只消费显式 Config，不受进程环境影响。
- 优先级：flag 给了任一条目 → 完全以 CLI 为准、忽略 env；env 不存在且无 flag → 未启用。

### 5.2 启用语义

策略启用 ⟺ 解析后 ≥1 条有效条目。零条目 = 未启用 = 上游原行为。无布尔开关、零隐式默认。

### 5.3 错误行为（fail-closed，`NewClient` 返回 error → 非零退出）

env 存在但空串 → 退出；任一条目解析失败 → 退出（报具体条目）；trim/跳过空段后零有效条目 → 退出；`local` 枚举接口失败 → 退出；`server` 条目存在但 `--server` host 解析失败 → 退出。

### 5.4 条目语法

```
entry   := base [ ":" port ]
base    := keyword | ipv4 | ipv6-bracket | ipv4cidr | ipv6cidr
keyword := "loopback" | "local" | "server"
port    := 1-65535 十进制（禁止服务名/0/前导+）
```

- IPv4 带端口：`127.0.0.1:5173`。**IPv6 带端口必须方括号**：`[::1]:5173`。
- **裸 IPv6 永远是完整地址条目（无端口）**：`::1:5173` 是合法 IPv6 地址 `::5173` 族的写法之一，按“地址、全部端口”处理——它**不会**产生“`::1` 限 5173 端口”的语义；要限端口必须写 `[::1]:5173`。测试钉住这一点。
- CIDR 不带端口段外的 `:`；条目不接受 zone（`fe80::1%eth0` 报错）；重复条目无害。

| 条目 | 含义 |
|---|---|
| `loopback` | 全部 IPv4/IPv6 回环（127/8 + ::1），全部端口 |
| `local` | `loopback` ∪ 本机接口地址（见 5.5），全部端口 |
| `server` | 启动时解析 `--server` host 得到的全部 IP，全部端口 |
| `10.0.0.5` / `10.0.0.0/24` / `[::1]` / `fe80::/10` | 指定 IP/CIDR，全部端口 |
| `127.0.0.1:5173` / `10.0.0.0/24:5173` / `[::1]:5173` / `local:5173` | 带端口窄条目 |

### 5.5 关键词语义细节

- **`local` = loopback ∪ 本机接口精确地址**：
  - 启动时 `net.Interfaces()`+`Addrs()` 枚举，每地址只取**地址本身**（等价 /32、/128），**绝不取接口前缀**（`192.168.4.160/24` 照收前缀 = 放行整个 /24）；Unmap；**排除 link-local（fe80::/10）**——其语义依赖接口 scope，本版不做 scope 级校验；
  - `loopback` 部分显式并入（127/8、::1），不依赖“操作系统恰好枚举到回环”；
  - **启动快照 + 每次连接只减不增复核**：快照是“最大允许集合”；每次生成拨号计划时重新枚举当前接口地址，`local` 的有效集合 = 快照 ∩ 当前。运行中新出现的地址不自动放行（须重启），已被移除/失效的地址立即失去授权——防止“换网后旧 IP 归了别的机器，旧快照仍放行出本机”。显式 IP/CIDR 条目不参与此复核（管理员显式声明，责任在配置者，文档写明）。
- **`server`**：启动时解析 `--server` host 全部结果进快照。控制连接不经策略，此关键字只影响“目标恰为 server 机器”的场景。
- **`loopback`**：`netip.Addr.IsLoopback()`（先 Unmap）。

### 5.6 目标检查算法

1. `net.SplitHostPort` 拆 host:port；端口必须 `strconv.ParseUint` 1-65535 成功（服务名/0/空 → 拒绝——策略模式收紧，上游默认行为允许服务名，文档写明差异）。
2. host 为 IP 字面量：`netip.ParseAddr`；带 zone → 拒绝；未指定地址（`IsUnspecified`）→ 拒绝；否则单元素候选。
3. host 为 hostname：`LookupHost` 全部结果；任一结果带 zone/未指定/解析失败/空 → 整体拒绝（不回退）。
4. 每候选 `netip.ParseAddr` → `Unmap` → 与全部条目比对：地址集 `Contains` 且（条目无端口 ∨ 条目端口==目标端口）。
5. 生成只含允许**字面 IP** 的不可变计划；计划为空 → 拒绝（SSH reject / SOCKS `ruleFailure` / UDP 直接 reject），目标零字节零连接。
6. 按计划顺序拨号（共用请求 ctx + 总 deadline）；任一成功即成——第一个允许 IP 连接失败会继续尝试下一个允许 IP。
7. 连接成功后核对 `RemoteAddr().IP`（Unmap 后）== 所拨候选；不等（理论上仅可能由未指定地址之类引起，而它已被拒）→ 关闭连接并按拒绝处理（复核是裁决，不只是审计）。

## 6. 安全语义要点（对应需求四逐条）

| 需求 | 落地 |
|---|---|
| 4.1 实际 IP 而非 hostname | §5.6 计划只含已验证字面 IP |
| 4.2 混合解析只连允许的 | §5.6 第 5-6 步 |
| 4.3 mapped IPv6/zone/CIDR/非法配置 | Unmap、`Prefix.Contains`、zone 目标拒绝、非法配置启动退出 |
| 4.4 fail closed | 解析/检查失败拒绝该次连接；配置失败拒绝启动；UDP 拒绝目标零数据报（channel 保留、数据报丢弃，见 §4 与 §12 决策 21） |
| 4.5 未启用=上游；启用但空/无效退出 | §5.2/§5.3（结构上不存在“启用且白名单空”） |
| 4.6 TCP+UDP 全覆盖；不安全模式明确拒绝 | 三接入点；策略模式禁非 reverse/stdio/--proxy |
| 4.7 代理路径 | 策略模式解析 URL 前拒绝 `--proxy`；控制连接不受 env 代理影响 |
| 4.8 拒绝日志含目标与原因、不含凭证 | 目标串经 `SafeTarget` 渲染（IP 字面量原样；hostname 只留进程随机密钥 HMAC-SHA256 前 8 位小写 hex——原文不可逆、同进程可关联；拆不出 host:port 或端口非法回退 `%q` 转义截断）用于 deny=Info、allow=Debug 与 tunnel 的 dial-policy 拒绝/拨号失败行，配合类别化原因；client logger 全局脱敏层（`SetRedact`）：启动即注册 auth 密码与 proxy 密码，此后所有 Info/Debug 行把凭证替换为 `[redacted]`、裸 `\r`/`\n` 中和为字面转义文本（Fork 继承脱敏与输出目的地；未注册时保持上游原行为）；config 拒绝回包只记固定文案 `server rejected client config`；tunnel Close 的错误文本在策略模式下 `%q` 转义；`Start` 日志 proxy URL `Redacted()`；go-socks5 内部日志置 `io.Discard` |
| 4.9 无热更新、重启生效 | 策略与显式条目启动快照；`local` 只减不增复核不是热更新（只收紧不放宽） |

SOCKS 补充：BIND/ASSOCIATE → `ruleFailure`（上游默认 PermitAll 但实现是 TODO→`commandNotSupported`；策略下两者都到不了实现层）。

## 7. 版本身份与产物契约

### 7.1 版本身份

- 不新增 `version` 子命令（沿用上游）；`chisel --version` 的 stdout **精确为** `1.12.0-wx.N` + 换行（上游 `main.go:45-47` 只打印 BuildVersion；带 Go 版本的是 help 文本，实测确认）。
- 分支 `wx/v1.12.0`（自 tag v1.12.0=`fe4f4fe`）；修订 tag `v1.12.0-wx.N`（N 从 1 起；上游版本变化时 N 重置，见 §10）。

### 7.2 产物（六个）

| 文件名（不含版本） | 平台 |
|---|---|
| `chisel_windows_amd64.exe` / `chisel_windows_arm64.exe` | windows amd64/arm64 |
| `chisel_linux_amd64` / `chisel_linux_arm64` | linux amd64/arm64 |
| `chisel_darwin_amd64` / `chisel_darwin_arm64` | darwin amd64/arm64 |

- 下载 URL：`https://github.com/qiangyt/chisel/releases/download/v1.12.0-wx.N/<file>`（升级只换 tag 段）。
- `SHA256SUMS.txt`：六行，文件名排序，`<64位小写hex>␣␣<裸文件名>`，LF 结尾；本地产物与发布后回读下载均 `sha256sum -c` 校验；Release API 断言资产恰好 7 个。
- 构建参数：`CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -trimpath -ldflags "-s -w -X github.com/jpillora/chisel/share.BuildVersion=<ver>"`（每条命令局部 env，不全局 export）。
- README 写明 Unix 下载后 `chmod +x` 与校验命令。

### 7.3 macOS 处理（不公证）

- darwin/arm64：Go 链接器自动 ad hoc 签名（`cmd/internal/codesign`，flags `0x20002 adhoc|linkerSigned`）；darwin/amd64：无签名（macOS 不强制）。
- **Linux 静态校验器**（`scripts/verify-macho.go`，用 `debug/macho`，本设计审查中已写原型实测通过）：arm64 必须恰有一个 `LC_CODE_SIGNATURE`，SuperBlob magic `0xfade0cc0`、CodeDirectory magic `0xfade0c02`、flags 含 adhoc 位、SHA-256 页哈希逐页重算一致、签名是文件末尾内容；amd64 必须无 `LC_CODE_SIGNATURE`。
- 不做 Developer ID/公证；文档如实表述；SHA-256 对最终字节计算。

### 7.4 发布机制（Actions 手动发布；含继承自动化清理）

**清理上游继承的自动发布（阻断项，审查发现）**：上游 `ci.yml` 对 `v*` tag push 自动跑 GoReleaser release job（写 GHCR/Docker Hub），`promote.yml` 在 release published 后自动改 Docker 浮动 tag，另有 `.github/goreleaser.yml`、`.github/ko-base.Dockerfile`。fork 必须**删除**：`promote.yml`、`goreleaser.yml`、`ko-base.Dockerfile`；`ci.yml` 改为纯测试（去掉 tag 触发与 release job）。不依赖“Fork 默认关 Actions/缺 secret 会失败”当防线。

**默认分支迁移清单（首发前逐项执行，2026-12-08 发布审查定稿；不能只做“添加 release.yml”一件事）**：

1. 切到公开 master，删除 `promote.yml`、`.github/goreleaser.yml`、`.github/ko-base.Dockerfile`。
2. 删掉 master `ci.yml` 的 `tags: ["v*"]` 触发与整个继承的 release job（保留纯测试 CI）。
3. 在 master 加入只有 `workflow_dispatch` 的 `release.yml`（即本文件所述的手动发布 workflow，随 tag 内容的构建脚本走）。
4. 启用 Actions 后核对：workflow 列表只有 CI + Release 两条，且 Release 无任何 push/release 自动触发。
5. 在公开默认分支保留一个最小 fork 首页说明（指向 fork Releases 与 tag 内完整 README），不让默认页仍是纯上游说明。
6. 首发前读取并保存将运行的 workflow 列表；首发后核对没有触发旧的 `Promote`/GoReleaser job（此项只能在 GitHub 上验证）。
7. 若改用清理后的 wx 分支当默认分支，同样必须清理其它活跃发布分支上的旧 workflow——不能只依赖切换默认分支。

**手动发布 workflow**：
- `release.yml` 只 `workflow_dispatch`（输入 tag），**必须放在默认分支 master 上**（GitHub 要求 workflow 文件在默认分支才能手动触发；审查发现的阻断项）。master = 上游 master + 仅这一个 workflow 提交（不承载 dial-policy 实现）；workflow checkout 输入的 tag，构建脚本随 tag 内容走。
- 步骤：① tag 输入先入 env、严格正则校验（`^v1\.12\.(0|[1-9][0-9]*)-wx\.[1-9][0-9]*$`——N 从 1 起、拒绝前导零、拒绝 branch/SHA）；② 解引用 annotated tag 得 commit、checkout、断言 HEAD 一致且工作区干净；③ `go vet ./...`；④ `CGO_ENABLED=1 go test ./...` 与 `CGO_ENABLED=1 go test -race ./...`（race 需 CGO；与构建的 CGO_ENABLED=0 分开、逐命令设 env）；⑤ `scripts/build-all.sh`（六产物 + `file` 核对 + `go version -m` 核对 GOOS/GOARCH/CGO_ENABLED=0/`vcs.revision`=tag commit/`vcs.modified=false` + Mach-O 校验器 + **仅 linux/amd64 原生 `--version` 冒烟**（其余五平台在 Linux 不可执行）+ sha256）；⑥ Release 生命周期（draft-first，2026-12-08 发布审查定稿）：先断言本地 dist 恰为七个文件 → 已存在同 tag Release 直接失败并给人工指引（删除该 Release 或发新 `wx.N`，**绝不往里补传**）→ 不存在则 `gh release create --verify-tag --draft` → 上传七个资产 → `gh release view --json assets` 断言 `.assets | length == 7` 且排序后资产名集合与期望七名完全相等（多一个少一个都失败，`scripts/release-assets-check.sh`）→ `gh release edit --draft=false` 转正；⑦ 转正后回读 7 个公开 URL 下载到空目录：**先 `cmp` 下载到的 `SHA256SUMS.txt` 与构建目录原件**，再用构建目录副本 `sha256sum -c`（2026-12-08 发布审查定稿：不得使用刚下载的校验文件自证）；失败时打印人工处理步骤（删除该 Release 或发新 `wx.N`）。
- 权限与凭证：顶层 `permissions: contents: read`；上传步骤单独 job 才 `contents: write`；checkout `persist-credentials: false`；`GH_TOKEN` 只传 Release 步骤；第三方 Action 全部钉完整 commit SHA。
- **可复现性**：`actions/setup-go` 钉 `go-version: 1.27.1` + `GOTOOLCHAIN=local` + 断言 `go env GOVERSION`（toolchain 指令不是版本锁，审查确认）；必须从远端已存在 tag 的干净 checkout 构建；本地同 tag 双目录重建逐字节一致（本审查已在 go1.27.1 实测六产物两轮构建 SHA-256 全同）；`go mod download` 后 `go mod verify`。
- 上游基线实测（go1.27.1，本审查完成）：`go test ./...` 全绿、`go test -race ./...` 全绿、六交叉构建格式正确、`darwin/arm64` ad hoc 签名逐页校验通过、`darwin/amd64` 无签名、`--version` 输出仅版本号、双轮构建逐字节一致。

## 8. 测试矩阵

### 8.1 单元测试（`share/dialpolicy`）

- 语法全形态 ×带不带端口；非法清单逐项断言（空串、坏 CIDR、带 zone、端口 0/65536/非数字/服务名、未知关键字、清理后零条目）。
- **`::1:5173` = 裸 IPv6 地址条目（全端口）**，不产生端口语义；`[::1]:5173` 才限端口（钉住审查发现的语法冲突）。
- 匹配：Unmap（`::ffff:127.0.0.1` 命中 `127.0.0.0/8`）、CIDR 边界、未指定地址拒绝、关键字展开（接口枚举/LookupHost/时间用注入 fake）。
- `local`：fake 接口列表验证只取地址不取前缀、排除 link-local、**只减不增复核**（当前接口集合变化后：快照有而当前无 → 拒；当前有而快照无 → 仍拒）。
- 计划生成：混合解析（允许+拒绝并存只留允许）、全拒绝、解析失败；多候选顺序保留。

### 8.2 集成测试（`test/e2e` 新增；本地回环 + 临时端口 + **本地真实 DNS 服务器**）

- 目标服务带 **Accept 计数器与字节数计数器**：
  - TCP 允许：连通；TCP 拒绝：SSH reject、目标 **Accept==0**（零字节不足以证明未连接，审查修正）；端口不匹配 → 拒绝。
  - UDP 允许：数据报到达；UDP 拒绝：目标数据报==0 且 channel 不进入 EOF 循环、后续正常包仍可走（审查发现的 EOF 循环回归）。
  - SOCKS：CONNECT 允许/拒绝（REP=`0x02 ruleFailure`）；**多允许地址逐个重试**（第一允许地址无监听失败、第二允许地址成功）；BIND/ASSOCIATE REP=`0x02`（策略）与上游未启用行为对照。
- **真实 DNS rebinding**：测试内起本地 DNS 服务器（真实 `net.Resolver` 走 UDP 协议，不用 fake）：混合地址（两目标服务都监听、断言只连允许侧）、全拒绝、SERVFAIL/空记录、同一 hostname 连续两次解析答案变化（第二次含不允许地址仍只连允许）。分别穿过 reverse TCP / SOCKS / UDP 三个真实入口。
- 并发：50 并发混合允许/拒绝，原子计数验证全部拒绝目标 Accept/数据报为 0；不同 hostname 并发各自计划隔离（审查发现的串单风险）。
- 重连：用独立 context 切断控制连接（上游 `setup_test.go` 的 server.Wait 会取消根 ctx，不能直接复用），重连后策略仍生效（允许通、拒绝仍拒）。
- 启动约束：策略+非 reverse/stdio/--proxy → 失败非零退出；env 空串/非法 → 退出。
- **未启用回归（审查修正：上游 e2e 并未覆盖全部形态）**：无策略时 reverse SOCKS CONNECT、reverse UDP、BIND/ASSOCIATE（上游 `commandNotSupported`）、非 reverse/stdio/--proxy 行为各有对照测试。

### 8.3 上游回归与门禁

- `go test ./...` 全绿（`main_test.go` 的 help flag 清单 + help-tag 检查两处同步）。
- `CGO_ENABLED=1 go test -race ./...` 全绿（本审查已在基线实测全绿）。
- 构建核对：本地与 CI 各跑一遍 §7.4 全套（file/go version -m/Mach-O 校验/--version 冒烟/sha256）；`server/` 目录 `git diff v1.12.0 -- server/` 为空。

## 9. 文档

- fork `README.md` 英文小节 "Dial policy"：动机、语法表、语义（fail-closed、local 快照+只减不增、重启生效、策略模式端口必须数字、zone/link-local 拒绝）、示例、下载校验说明。
- 中文设计 = 本文件；实施计划在 `docs/superpowers/plans/`；不写 home memory。

## 10. 上游同步方式

- 版本规则：`v<上游版本>-wx.N`；**上游版本变化时 N 重置为 1**（合入 v1.12.1 → `v1.12.1-wx.1`，不是 `v1.12.0-wx.2`）；patch 线用 `wx/v1.12.x` 分支。
- **每次上游合并（任何 minor/patch）必须重做出口清单审计**（§3.1 的教训：上游 master 已出现 `udpsocks` 新出口，无 Dial 可注入）——合并前 diff 上游 `share/tunnel/`、`client/` 的网络调用面，新增出口须接入 dialpolicy 或策略模式显式拒绝（如 `r.UDPSocks`）。
- 升大版本：新开 `wx/v1.13.x` 重放 fork 提交（提交保持小而独立）→ 全量测试 + 出口审计 → 新 release。
- **升上游版本线时必须同步更新（2026-12-08 发布审查定稿）**：① 默认分支 `release.yml` 里写死的 tag 正则（`v1\.12\.` 段随版本线改，否则新 tag 会被拒）；② README 里的 tag 示例；③ Go 工具链钉点（`release.yml` 的 setup-go `go-version` + `GOVERSION` 断言 + `ci.yml` matrix）；④ `scripts/build-all.sh` 六目标清单（如上游新增平台产物则同批扩）。这四处漏改会让升级后的第一个 tag 无法发布。
- fork master 只含清理后的 workflow 集合（§7.4 迁移清单），不跟进上游 master 其他变化。

## 11. 下游契约（tunnel-client 提案恢复时引用）

- `pins.env` 钉 `CHISEL_VERSION=1.12.0-wx.N` + 六个 sha256（文件名 §7.2）。
- kailash 启动组合：`CHISEL_DIAL_ALLOW="local${KAILASH_EXTRA_DIAL_TARGETS:+,$KAILASH_EXTRA_DIAL_TARGETS}"`（默认 `--dial-allow local` 一条；额外目标逗号分隔可带端口）。
- 目标二修订记录：kailash 默认允许范围 = **local + 额外**（原“回环+server+额外”）；去掉 `server`（控制连接不经策略，engine 不借隧道连自身机器，关键字保留）；回环升为 local（覆盖绑非回环本机地址的服务，trade-off：这些服务经隧道可达、边界仍出不了本机——依赖 §5.5 只减不增复核维持该边界）；局域网其他机器必须显式追加。
- 动态告知端口：不做；本地启动参数 + 重启生效。

## 12. 决策记录

| # | 决策 | 来源 |
|---|---|---|
| 1 | 产物六个（原文“五”为笔误） | 用户 |
| 2 | 不新增 version 子命令 | 用户 |
| 3 | submodule `/data1/tangka-workspace/chisel`，origin=github qiangyt/chisel，upstream=jpillora/chisel；不进 kailash/forks | 用户 |
| 4 | Actions workflow_dispatch 手动发布，Ubuntu runner | 用户 |
| 5 | 统一目标拨号器 + 策略模式仅 reverse remotes + 不改 server | 用户（三案选定） |
| 6 | `--dial-allow` 重复条目 + env；完全显式、零隐式默认、无布尔开关 | 用户 |
| 7 | 条目支持可选端口；IPv6 带端口必须方括号；`::1:5173`=裸地址条目 | 用户 + 审查修正语法矛盾 |
| 8 | kailash 默认条目 = `local` | 用户 |
| 9 | 动态告知端口不做；重启生效 | 用户（需求四.9） |
| 10 | `server` 移出 kailash 默认组合（关键字保留） | 用户 |
| 11 | `DialAllow` 放 `chclient.Config`；env 只在 CLI 层读 | 配置审查 |
| 12 | SOCKS 每请求不可变计划入 context；每 channel 一个 socks5.Server | 安全+配置审查 |
| 13 | UDP 拒绝前移到 Accept 前；拒绝不关 channel | 安全审查（EOF 循环） |
| 14 | zone/link-local 目标策略模式拒绝；`local` 排除 link-local | 安全审查（跨接口放行） |
| 15 | `local` = 快照上限 + 每连接只减不增复核 | 安全审查（地址易主） |
| 16 | 删除上游继承自动发布（ci release job/promote/goreleaser 资产）；release.yml 放默认分支 master | 构建审查（两阻断项） |
| 17 | Go 钉 1.27.1 + GOTOOLCHAIN=local；干净 checkout + vcs 戳校验；双构建逐字节一致 | 构建审查 + 本审查实测 |
| 18 | Linux Mach-O 静态校验器；仅 linux/amd64 做 --version 冒烟 | 构建审查 + 原型实测 |
| 19 | 上游合并必须出口清单审计；上游版本变化 N 重置 | 安全+构建审查 |
| 20 | 日志脱敏：目标串 %q 转义、proxy URL Redacted()、socks5 内部日志 Discard | 安全审查（凭证反射） |
| 21 | 被拒绝的 UDP 目标：channel 照常 Accept、数据报解码后丢弃（推翻决策 13 的「Accept 前 reject」）——上游 server 把 OpenChannel 拒绝当作会话级致命错误，reject 会断开控制会话并触发重连循环；丢弃形态下目标零接触、控制会话不受影响 | 运行期实测（决策 13 原判据有误） |
| 22 | 长寿命 UDP channel 每 flow 用 `RefreshPlan` 刷新计划：只复用旧计划已授权的字面 IP（不做 DNS）、按当前策略与当前接口集合重过滤、生成全新每-flow deadline——防「local 撤回后旧计划仍放行」的过期授权，也防旧预算耗尽后长 channel 进入永久拒绝的死状态 | 运行期实测（过期授权 + 死模式） |
| 23 | mapped-unspecified（`::ffff:0.0.0.0`）先归一化再检查（zone 拒绝 → Unmap → unspecified 拒绝的固定顺序）——它在 Unmap 前不是未指定地址，不先 Unmap 会漏检；条目/server 展开/目标字面量/DNS 结果/计划候选五处入口一致执行 | 安全审查（normalize 顺序回归） |
| 24 | 日志防凭证反射升级（决策 20 的 `%q` 转义不够）：server 在 auth 期学到客户端密码后可经 channel 目标/SOCKS FQDN/config 拒绝包把它反射进日志（独立复现 4 例：R1 deny 行带原始目标、R2 config 拒绝 payload 伪造多行日志、R3 go-socks5 "blocked by rules" 错误携裸换行 FQDN、R4 Failed-to-dial 行带原始 hostPort）。修法：① `dialpolicy.SafeTarget`（IP 原样 / hostname=进程随机 HMAC 前 8 hex / 失败回退全转义）替换 deny/allow 与 tunnel dial-policy 行的 `%q` 原文渲染；② cio logger `SetRedact` 全局脱敏层（密码→`[redacted]`、裸 `\r`/`\n`→字面转义，Fork 继承脱敏与输出目的地，未注册=上游原行为），client 启动注册 auth/proxy 密码；③ config 拒绝 payload 永不进日志（固定文案）；④ tunnel Close 错误文本策略模式 `%q` 转义 | 安全审查（日志脱敏，2026-12-08 独立复审） |
| 25 | e2e 端口分配器 `availablePort` 加通配绑定探针+重试（上限 50 次）：上游"监听 :0→关闭→返回"的 TOCTOU 在真实 CI 上失败（`Client cannot listen on 39487=>42351`，上游 1.12-review-tasks 自记的已知缺陷）；探针与 `CanListen`/真实监听同形（`0.0.0.0:port`），被残留连接占用的端口直接跳过 | Release workflow 首跑实测失败 + 上游自记缺陷 |

## 13. 许可

上游 MIT（Jaime Pillora）。fork 保持 MIT。
