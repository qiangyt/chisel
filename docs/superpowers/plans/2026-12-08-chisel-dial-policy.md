# chisel dial-policy fork Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 chisel v1.12.0 上实现 client 侧目标白名单（`--dial-allow`/`CHISEL_DIAL_ALLOW`），覆盖 reverse TCP/SOCKS/UDP 三条目标路径，fail-closed，外加六平台构建与手动发布资产。

**Architecture:** 新增 `share/dialpolicy` 包（解析-检查-连接一体化，每请求生成不可变“拨号计划”只含允许的字面 IP）；`tunnel.Config` 增加策略字段并接入 TCP/UDP/SOCKS 三处；`chclient.Config` 增加 `DialAllow`；server 零改动。

**Tech Stack:** Go 1.27.1、golang.org/x/crypto/ssh、github.com/armon/go-socks5、golang.org/x/net/dns/dnsmessage（测试用本地 DNS）、debug/macho（产物校验）。

**设计文档（唯一需求源）:** `docs/superpowers/specs/2026-12-08-chisel-dial-policy-design.md` — 每个任务实现前先读对应章节。

## Global Constraints

- 不 commit、不 push；所有改动留在 `/data1/tangka-workspace/chisel` 工作区
- 分支 `wx/v1.12.0`，基线 = tag `v1.12.0`（commit `fe4f4fe7e6a849b4aa6d1b8ee47037e16033f42a`）
- `git diff v1.12.0 -- server/` 必须为空（server 零改动）
- 上游模块路径不变；不新增任何第三方依赖（dnsmessage/macho 均来自现有依赖或标准库）
- 策略不进 `settings.Config`/SSH 线上配置；回 server 的错误文本只用通用 `access denied`
- 所有新日志不得含 AUTH/密码/代理凭证；不可信目标串必须 `%q` 转义且截断到 256 字节
- 全部验证命令在 `/data1/tangka-workspace/chisel` 内执行；需要网络的 go 命令加 env `HTTPS_PROXY=http://proxy.wxcount.com:10081 HTTP_PROXY=http://proxy.wxcount.com:10081`
- 每个 task 结束：报告改动文件清单，**不 commit**

---

### Task 1: 建分支与 `share/dialpolicy` 解析/构建（Policy.New + parseEntry）（⏱ 12-08 02:22 → 12-08 08:20，耗时 358 分钟）

**Files:**
- Create: `share/dialpolicy/policy.go`（类型、New、parseEntry、local/server 展开、匹配）
- Test: `share/dialpolicy/policy_test.go`

**Interfaces (Produces，后续任务依赖):**
```go
package dialpolicy

type Logger interface {
    Infof(format string, v ...any)
    Debugf(format string, v ...any)
}
type ResolveFunc func(ctx context.Context, host string) ([]string, error)
type EnumerateFunc func() ([]netip.Addr, error)

// New: entries==nil/len==0 → (nil, nil) 表示未启用；
// len(entries)>0 但清理后零有效条目/任一条目非法 → 非 nil error（fail-closed 启动退出）。
// serverHost 仅在条目含 "server" 时解析（resolve==nil 用 net.DefaultResolver.LookupHost）。
// enumerate==nil 用默认本机接口枚举（unmap、剥 zone、排除 link-local fe80::/10、只取地址本身）。
func New(entries []string, serverHost string, log Logger, resolve ResolveFunc, enumerate EnumerateFunc) (*Policy, error)
func (p *Policy) Enabled() bool // nil 安全
```

**Step 1: 建分支**

```bash
cd /data1/tangka-workspace/chisel && git status --short   # 仅 docs/ 未跟踪
git switch -c wx/v1.12.0 v1.12.0
git log -1 --format='%H'   # 期望 fe4f4fe7e6a849b4aa6d1b8ee47037e16033f42a
```

**Step 2: 写失败测试**（表驱动，覆盖设计 §5.3/§5.4/§5.5 全部行为）

`policy_test.go` 要点（每条一个子测试，断言 `New` 的 (policy,error)）：

```go
func TestNewValid(t *testing.T) {
    // each: entries → expect enabled, and check(t, p) 验证内部展开
    cases := []struct{ name string; entries []string; serverHost string }{
        {"loopback", []string{"loopback"}, ""},
        {"local", []string{"local"}, ""},
        {"server", []string{"server"}, "127.0.0.1"},
        {"cidr4", []string{"10.0.0.0/24"}, ""},
        {"cidr4-port", []string{"10.0.0.0/24:5173"}, ""},
        {"ip4-port", []string{"127.0.0.1:5173"}, ""},
        {"ip6-bare", []string{"::1:5173"}, ""},        // 裸 IPv6=地址条目，无端口
        {"ip6-bracket-port", []string{"[::1]:5173"}, ""},
        {"mixed", []string{"loopback", " 10.0.0.5 ", ""}, ""}, // 空段跳过
        {"dup", []string{"loopback", "loopback"}, ""},
    }
}
func TestNewInvalid(t *testing.T) {
    // 全部必须返回 error：
    // []string{""}, []string{"  "}          → 清理后零条目
    // []string{"bad"}, []string{"10.0.0.0/99"}, []string{"10.0.0.0:99999"},
    // []string{"127.0.0.1:0"}, []string{"127.0.0.1:http"}, []string{"127.0.0.1:+80"},
    // []string{"::1:5173:80"}               → 既非合法裸 IPv6 也拆不出端口 → error
    // []string{"fe80::1%eth0"}              → zone 拒绝
    // []string{"[::1]:5173:9"}              → error
    // []string{"loopback", "nonsense"}      → 好坏混合整体失败
}
func TestIPv6BareIsNotPort(t *testing.T) {
    // "::1:5173" 构建的 policy 对目标 "[::5173的展开地址]:任意端口" 匹配为地址条目（全端口），
    // 且对 "[::1]:5173" 不匹配（地址不同）——钉住审查发现的语法冲突
}
func TestServerKeywordResolve(t *testing.T) {
    // resolve fake 返回 "1.2.3.4,5.6.7.8"；解析失败 → New 返回 error
}
func TestLocalEnumeration(t *testing.T) {
    // enumerate fake 返回 {192.168.4.160(+"/24"来源语义由 fake 模拟为仅地址), fe80::1%eth0→枚举层已剥zone且排除link-local, ::ffff:10.0.0.9→unmap}
    // 断言: 10.0.0.9 允许；192.168.4.161（同/24 网段其他地址）不允许；fe80::1 不允许（link-local 排除）
}
```

**Step 3: 跑测试确认失败** — `go test ./share/dialpolicy/` → FAIL（包不存在）

**Step 4: 实现 `policy.go`**

核心逻辑（完整实现，不是伪码）：

```go
type entryKind int
const (kwLoopback entryKind = iota; kwLocal; kwServer; kwPrefix)

type entry struct {
    kind   entryKind
    prefix netip.Prefix // kwPrefix 时有效；构造时即 Masked()
    port   int          // 0 = 全端口
}

func parseEntry(raw string) (entry, error) {
    s := strings.TrimSpace(raw)
    if s == "" { return entry{}, errEmpty }
    // 1) keyword
    for kw, kind := range map[string]entryKind{"loopback": kwLoopback, "local": kwLocal, "server": kwServer} {
        if s == kw { return entry{kind: kind}, nil }
        if rest, ok := strings.CutPrefix(s, kw+":"); ok { p, err := parsePort(rest); if err != nil { return entry{}, err }; return entry{kind: kind, port: p}, nil }
    }
    // 2) [v6]:port 或 [v6]
    if rest, ok := strings.CutPrefix(s, "["); ok {
        addrPart, after, found := strings.Cut(rest, "]")
        if !found { return entry{}, fmt.Errorf("missing ]") }
        a, err := netip.ParseAddr(addrPart)
        if err != nil { return entry{}, err }
        if a.Zone() != "" { return entry{}, fmt.Errorf("zone not allowed") }
        if a.IsUnspecified() { return entry{}, fmt.Errorf("unspecified address not allowed") }
        port := 0
        if after != "" { p, err := parsePort(strings.TrimPrefix(after, ":")); if err != nil || !strings.HasPrefix(after, ":") { return entry{}, err }; port = p }
        return entry{kind: kwPrefix, prefix: netip.PrefixFrom(a, a.BitLen()), port: port}, nil
    }
    // 3) CIDR（v4/v6）；v4 CIDR 允许 ":port" 后缀
    if pfx, err := netip.ParsePrefix(s); err == nil {
        if strings.Contains(pfx.Addr().String(), ":") || pfx.Addr().Is6() { /* v6 CIDR 无端口（ParsePrefix 已拒 zone）*/ return entry{kind: kwPrefix, prefix: pfx.Masked()}, nil }
        return entry{kind: kwPrefix, prefix: pfx.Masked()}, nil
    }
    // 4) 裸 IP（v4 或 v6；裸 v6 永远无端口）
    if a, err := netip.ParseAddr(s); err == nil {
        if a.Zone() != "" { return entry{}, fmt.Errorf("zone not allowed") }
        if a.IsUnspecified() { return entry{}, fmt.Errorf("unspecified address not allowed") }
        return entry{kind: kwPrefix, prefix: netip.PrefixFrom(a.Unmap(), a.BitLen())}, nil
    }
    // 5) v4:port / v4CIDR:port
    if host, portStr, ok := strings.Cut(s, ":"); ok {
        if _, err := strconv.ParseUint(portStr, 10, 16); err == nil {
            p, err2 := parsePort(portStr); if err2 != nil { return entry{}, err2 }
            if pfx, err3 := netip.ParsePrefix(host); err3 == nil && pfx.Addr().Is4() {
                return entry{kind: kwPrefix, prefix: pfx.Masked(), port: p}, nil
            }
            if a, err4 := netip.ParseAddr(host); err4 == nil && a.Is4() && a.Zone() == "" && !a.IsUnspecified() {
                return entry{kind: kwPrefix, prefix: netip.PrefixFrom(a.Unmap(), 32), port: p}, nil
            }
        }
        return entry{}, fmt.Errorf("invalid entry %q", raw)
    }
    return entry{}, fmt.Errorf("invalid entry %q", raw)
}
func parsePort(s string) (int, error) {
    if s == "" || s[0] == '0' && len(s) > 1 { /* 拒绝空与带前导0歧义? 允许前导0: 用 ParseUint 即可；仅拒绝空 */ }
    n, err := strconv.ParseUint(s, 10, 16) // ParseUint 拒绝 '+/-'
    if err != nil || n == 0 { return 0, fmt.Errorf("port must be 1-65535") }
    return int(n), nil
}
```

注意实现细节（写代码时落实）：keyword 前缀匹配必须整词（`localX` 不能命中 `local`——按上面 CutPrefix+剩余必为 `:port` 已保证）；`netip.ParsePrefix` 拒绝 zone；bare v6 走第 4 步直接成地址条目（这就是 `::1:5173` 无端口语义的原因）。

`Policy` 结构与匹配：

```go
type Policy struct {
    log        Logger
    entries    []entry
    serverAddrs []netip.Addr // "server" 展开（unmap 后）
    localSnapshot []netip.Addr // "local" 启动快照（unmap、无 zone、无 link-local）
    enumerate  EnumerateFunc
}

func (p *Policy) allows(addr netip.Addr, port int, localNow []netip.Addr) bool {
    a := addr.Unmap()
    for _, e := range p.entries {
        if e.port != 0 && e.port != port { continue }
        switch e.kind {
        case kwLoopback:
            if a.IsLoopback() { return true }
        case kwLocal:
            if a.IsLoopback() || containsAddr(p.localSnapshot, a) && containsAddr(localNow, a) { return true }
        case kwServer:
            if containsAddr(p.serverAddrs, a) { return true }
        case kwPrefix:
            if e.prefix.Contains(a) { return true }
        }
    }
    return false
}
```

运行期 local 生效集合 = `enumerate()` 结果（失败按空处理=只收紧）；`containsAddr` 用 `netip.Addr.Compare`。kwLocal 语义 = 快照∩当前（只减不增）——loopback 部分不受当前枚举影响。

**Step 5: 跑测试到全绿** — `go test ./share/dialpolicy/ -v`，PASS

**Step 6: 报告（不 commit）**

---

### Task 2: dialpolicy 计划与受控拨号（Plan / DialContext / DialPlan / 日志脱敏）（⏱ 12-08 08:22 → 12-08 依 08:37，经一轮 I-1 修复+复审）

**Files:**
- Create: `share/dialpolicy/dial.go`
- Test: `share/dialpolicy/dial_test.go`

**Interfaces:**
```go
type Plan struct {
    Target string       // 原始 host:port（仅日志用，调用方必须 %q 输出）
    Port   int
    Addrs  []netip.Addr // 允许的字面 IP，保持解析顺序
}
// Plan: 解析+过滤生成计划；空计划/解析失败/带 zone/未指定 → *DenyError
func (p *Policy) Plan(ctx context.Context, hostPort string) (*Plan, error)
// DialContext: Plan 后按计划逐个拨（TCP/UDP），成功后核对 RemoteAddr
func (p *Policy) DialContext(ctx context.Context, network, hostPort string) (net.Conn, error)
// DialPlan: 用已构建计划拨（UDP channel / SOCKS hooks 用）
func (p *Policy) DialPlan(ctx context.Context, network string, plan *Plan) (net.Conn, error)

type DenyError struct{ Detail string } // Error() 恒返回 "access denied"（回对端安全）；Detail 仅本地日志
func (e *DenyError) Error() string
func Deny(detail string) *DenyError
func EscapeTarget(s string) string // 截断 256 字节 + %q 转义
```

**Step 1: 失败测试**（`dial_test.go`，用 fake resolver + 本地 `net.Listen` 真实 TCP）：

- `TestPlanMixedResolution`：fake 返回 `{127.0.0.1, 127.0.0.2}`，条目仅 `127.0.0.1` → Plan.Addrs==[127.0.0.1]
- `TestPlanAllDenied` / `TestPlanResolveFailure` / `TestPlanEmptyHost`（无 ':' → DenyError）/ `TestPlanBadPort`（`:http`、`:0`、`:99999` → DenyError）
- `TestPlanUnspecifiedAndZone`：目标 `0.0.0.0:80`、`[fe80::1%eth0]:80` → DenyError
- `TestMappedV6MatchesV4Rule`：条目 `127.0.0.0/8`，fake 返回 `::ffff:127.0.0.1` → 命中且 Plan.Addrs[0]==127.0.0.1（unmap）
- `TestDialRetriesAllowedCandidates`：两个允许 IP，第一个指向无监听端口（close 掉的 listener），第二个真 echo server → 连接成功落在第二个；**第一失败不回退到任何不允许地址**
- `TestDialDeniedZeroContact`：目标服务已监听但不在白名单 → DenyError 且 server 的 Accept 计数==0
- `TestRemoteAddrVerify`：用自定义 listener Accept 后改接别的 conn 模拟不等地址 → 连接被关、返回 DenyError（此测试可直接单测 verify 函数）
- `TestUDPPlanDial`：network="udp" → DialPlan 返回 *net.UDPConn 且 echo 可往返
- `TestLogRedaction`：logger fake 捕获输出；deny 目标串含 `\n` 与 AUTH 字样 → 输出中被 `%q` 转义为一行、无裸换行
- `TestDeadlineShared`：fake resolver sleep 超过 ctx deadline → 返回 DenyError（fail closed）

**Step 2: 跑失败** → **Step 3: 实现 `dial.go`**：

- `Plan`：`net.SplitHostPort` → 端口 `parsePort`（复用 Task1，导出为包内函数）；host 判断 `netip.ParseAddr`（带 zone/未指定 → Deny）否则 `resolve(ctx, host)` → 逐个 ParseAddr+Unmap（zone/未指定 → Deny）→ `allows` 过滤（用 `p.currentLocal()`）→ 空 → Deny
- `DialPlan`：`d := net.Dialer{}`；总 deadline = `time.Now().Add(dialTimeout())`（`settings.EnvDuration("DIAL_TIMEOUT", 30*time.Second)`——import `share/settings`）；每候选：剩余时间 `context.WithDeadline`，literal 地址 `net.JoinHostPort(addr.String(), strconv.Itoa(plan.Port))`（v6 自动加括号），成功 → `verifyRemote(conn, addr)`：解析 RemoteAddr、Unmap、`Compare==0` 否则 Close+Deny
- network 白名单 `tcp/tcp4/tcp6/udp/udp4/udp6`（`4/6` 后缀按族过滤候选，违反 → Deny）
- deny 时 `p.log.Infof("[dial-policy] denied %s: %s", EscapeTarget(target), detail)`；allow 成功 `p.log.Debugf("[dial-policy] allowed %s via %s", EscapeTarget(target), addr)`

**Step 4: 全绿** → **Step 5: 报告（不 commit）**

---

### Task 3: client 配置接线（chclient.Config + NewClient 约束 + main.go env + help 测试同步）（⏱ 08:37 → 12-08 08:49，Approved）

**Files:**
- Modify: `client/client.go`（Config 两字段 + NewClient 构建策略）
- Modify: `main.go`（client run 路径 env 读取；`client.Start` 的 proxy 日志改 `Redacted()`）
- Modify: `main_test.go`（help flag 清单加 `dial-allow`）
- Test: `client/client_dialpolicy_test.go`

**Interfaces:**
```go
// client.Config 新增：
DialAllow []string `opts:"name=dial-allow,short=-" help:"Local dial whitelist ..."` // 文案按设计 §5 语法写全（可重复、条目语法、fail-closed、仅 reverse、重启生效）
ResolveDialTargets func(ctx context.Context, host string) ([]string, error) `opts:"-"` // 策略解析注入点（对齐上游 Config.DialContext opts:"-" 先例；nil=系统 DNS）
// client.Config 不加 env 逻辑——env 只在 main.go 读
```

**Step 1: 失败测试** `client_dialpolicy_test.go`：
- `TestNewClientPolicyConstraints`：`DialAllow=["loopback"]` + 非 reverse remote `"3000:127.0.0.1:3000"` → error 含 "reverse"；+ stdio → error；+ `Proxy:"http://x"` → error；全 reverse `R:1080:socks` → 成功且 client 有 policy（通过导出断言辅助：测试同包可访问私有字段）
- `TestNewClientNoPolicy`：无 DialAllow + 非 reverse remote → 成功（上游行为不变）
- `TestNewClientInvalidEntry`：`DialAllow=["nonsense"]` → error（fail-closed 启动）
- `TestNewClientPolicyNotInWireConfig`：断言 `client.computed`（settings.Config）不含任何策略数据（结构上只有 Version/Remotes——直接字段断言）

**Step 2: 失败 → Step 3: 实现**

`client.go` 在 remotes 校验循环之后、sshConfig 之前插入：

```go
if len(c.DialAllow) > 0 {
    for _, r := range client.computed.Remotes {
        if r.Stdio { return nil, errors.New("dial policy cannot be used with stdio remotes") }
        if !r.Reverse { return nil, fmt.Errorf("dial policy requires reverse-only remotes, got %q", r.String()) }
    }
    if c.Proxy != "" { return nil, errors.New("dial policy cannot be used with --proxy") }
    policy, err := dialpolicy.New(c.DialAllow, u.Hostname(), client.Logger, c.ResolveDialTargets, nil)
    if err != nil { return nil, err }
    client.tunnel = tunnel.New(tunnel.Config{ ..., DialPolicy: policy })
}
```
（把现有 `client.tunnel = tunnel.New(...)` 移入 if/else 两分支共享构造，`DialPolicy` 字段仅在启用时非 nil；`tunnel.Config` 字段在 Task 4 加，本 task 先加字段占位 `DialPolicy *dialpolicy.Policy` 到 tunnel.Config——仅字段，不改 tunnel 行为，保证编译。）

`main.go` client run 路径（`newClientOptions` 的 Run/调用 NewClient 之前）：

```go
if len(o.DialAllow) == 0 {
    if v, ok := os.LookupEnv("CHISEL_DIAL_ALLOW"); ok {
        o.DialAllow = strings.Split(v, ",") // 空串→[""]→New 报错（env 显式设置但为空 = fail-closed）
    }
}
```

`client.Start` 日志脱敏（上游 `client.go:264`）：`via = " via " + c.proxyURL.Redacted()`。

`main_test.go`：client help flags 期望清单加入 `--dial-allow`。

**Step 4:** `go test ./client/ . ./share/...` 全绿 → **Step 5: 报告（不 commit）**

---

### Task 4: tunnel 接线 TCP+UDP（Accept 前计划化、UDP flow 用计划拨号、EOF 循环回归）（⏱ 08:49 → 12-08 09:22，Approved）

**Files:**
- Modify: `share/tunnel/tunnel.go`（Config 字段已在 Task3；`New` 中策略模式不建全局 socks 单例——本 task 仅 TCP/UDP，SOCKS 分支 Task 5）
- Modify: `share/tunnel/tunnel_out_ssh.go`（handleSSHChannel 计划化 + TCP/UDP 分支）
- Modify: `share/tunnel/tunnel_out_ssh_udp.go`（udpHandler/udpConns 接收计划；拨号不持锁 DNS）
- Test: `test/e2e/dialpolicy_tcp_udp_test.go`

**Step 1: 失败测试**（`test/e2e`，走真实 chserver+chclient 栈，目标为字面 IP——`Config.DialAllow` 直接可用；回环 listener 带计数器）：

- `TestPolicyTCPAllow`：`R:0:limits...` 远端 `R:0:127.0.0.1:$TGT` + `DialAllow=["127.0.0.1"]` → 数据往返、目标 Accept==1
- `TestPolicyTCPDenyBeforeAccept`：目标 `127.0.0.2`（同机另一回环地址，listener 已起）不在白名单 → 连接失败（EOF/refused 语义）且目标 **Accept==0**
- `TestPolicyTCPPortMismatch`：`DialAllow=["127.0.0.1:9"]`，目标 9223 端口 → 拒绝、Accept==0
- `TestPolicyUDPAllowDeny`：`R:0:127.0.0.1:$TGT/udp` 允许/拒绝各一；拒绝 → 目标数据报==0；**随后同一 channel 发允许目标包仍正常**（EOF 循环回归：拒绝在 Accept 前整 channel reject，不产生半死 channel——按上游行为对非策略 UDP 目标不可达时的表现写对照断言）
- `TestPolicyDisabledUpstreamBehavior`：无 DialAllow + 同样拒绝目标 → 上游行为（连接被建立/拒绝由系统决定），Accept 计数不要求 0（对照组）
- `TestPolicyRequiresReverse` 已在 Task3 覆盖，不重复

e2e 布局参考 `setup_test.go` 的 `testLayout`（fileServer 换成计数 TCP/UDP echo helper，写在本测试文件内）。

**Step 2: 失败 → Step 3: 实现**

`handleSSHChannel`（策略分支）：

```go
var plan *dialpolicy.Plan
policy := t.Config.DialPolicy
if policy != nil && !socks { // socks 目标是 "socks" token，计划在 SOCKS hooks 内做
    p2, err := policy.Plan(ctx, hostPort)
    if err != nil {
        t.Infof("Denied connection to %s (dial policy)", dialpolicy.EscapeTarget(hostPort))
        ch.Reject(ssh.Prohibited, "access denied")
        return
    }
    plan = p2
}
// TCP 拨号: policy!=nil → policy.DialPlan(ctx, "tcp", plan)；else 原 net.Dialer
// UDP: handleUDP(l, stream, hostPort, plan) 签名扩展；udpConns.dial 改 dialPlan(id, plan)：
//      锁内 net.Dial("udp", literal)（无 DNS）；plan==nil 走原 net.Dial("udp", addr)（上游行为）
```

**Step 4:** `go test ./share/... ./test/e2e/ -run 'Policy|Dial'` 绿，随后 `go test ./...` 全绿 → **Step 5: 报告（不 commit）**

---

### Task 5: SOCKS per-channel 策略服务器 + 日志 Discard（⏱ 09:22 → 12-08 09:42，Approved，Rules-Allow 偏差经源码实证成立）

**Files:**
- Create: `share/dialpolicy/socks.go`
- Modify: `share/tunnel/tunnel_out_ssh.go`（socks 分支：策略 → 每 channel server；非策略 → 上游单例）
- Test: `share/dialpolicy/socks_test.go`、`test/e2e/dialpolicy_socks_test.go`

**Interfaces:**
```go
// socks.go（import github.com/armon/go-socks5）
// 为单个 SSH channel 构建绑定 ctx 的 socks5.Server：
//   Logger: log.New(io.Discard, "", 0)（防 go-socks5 原始日志绕过脱敏）
//   Resolver: 一次 resolve 全部地址→过滤→Plan 放入返回 ctx（key: 内部类型）；返回第一个允许 IP
//   Rules: 仅 ConnectCommand；FQDN→用 Resolver 已放 ctx 的 Plan；IP 字面量→现构单 IP Plan；
//          拒绝→ (ctx, false)（go-socks5 回 ruleFailure）
//   Dial: 只从 ctx 取 Plan；无 Plan/端口不符→拒绝错误 "access denied"；
//         逐候选 policy.DialPlanCtx（总 deadline 复用 DIAL_TIMEOUT）
func (p *Policy) NewSOCKSServer(channelCtx context.Context) *socks5.Server
```

**Step 1: 失败测试**

单元（`socks_test.go`，直接调 `ServeConn` 于 `net.Pipe`，SOCKS5 二进制客户端用 `golang.org/x/net/internal/socks`？——x/net 内部包不可导入；改为手写最小 SOCKS5 握手字节（greeting 0x05 0x00、请求 0x05 0x01 0x00 ATYP ADDR PORT，读 REP）——断言 REP 码）：
- FQDN 目标经 fake ResolveDialTargets 两允许 IP：第一 IP 无监听、第二 echo → REP==0x00 且数据通（**多候选重试**）
- 全不允许 → REP==0x02（ruleFailure）
- BIND(0x02)/ASSOCIATE(0x03) → REP==0x02
- 并发 20 个不同 fake 主机名各自计划（竞态下数据不串，race 下跑）

e2e（真实栈）：`R:0:socks` + DialAllow=["127.0.0.1"] → 经 client 本地 SOCKS 端口 CONNECT 允许/拒绝目标；`CHISEL_DIAL_ALLOW` 不参与（库层）。

**Step 2: 失败 → Step 3: 实现**（如上契约；`tunnel_out_ssh.go`：

```go
if socks {
    if policy != nil { err = policy.NewSOCKSServer(ctx).ServeConn(cnet.NewRWCConn(stream)) }
    else { err = t.handleSocks(stream) }
}
```
`NewSOCKSServer` 返回 error 场景不存在（socks5.New 不败），忽略第二返回值需注释说明。

**Step 4: 全绿 → Step 5: 报告（不 commit）**

---

### Task 6: 本地 DNS 基础设施 + rebinding 套件 + 未启用回归 + 重连/并发（⏱ 09:42 → 12-08 10:07，Approved，Task3 ⚠️义务已闭环）

**Files:**
- Create: `test/e2e/dnsserver_test.go`（dnsmessage 最小 UDP DNS server：题目→配置 A/AAAA，其余 SERVFAIL；`net.Resolver{PreferGo:true, Dial:→server}`）
- Create: `test/e2e/dialpolicy_rebind_test.go`
- Create: `test/e2e/nopolicy_regression_test.go`

**Step 1: DNS server + rebinding 测试（全部经真实栈，`Config.ResolveDialTargets` 注入 `resolver.LookupHost`）**：
- 混合解析：主机名→`{允许IP, 拒绝IP}`，两侧都监听 → 只允许侧 Accept>0、拒绝侧==0
- 全拒绝 → 双侧 0
- SERVFAIL/空记录 → 连接失败
- 答案漂移：同一名字第一次 `{允许}` 第二次 `{拒绝}`（rebinding）→ 两次都只按当次答案过滤，拒绝侧 0
- TCP/SOCKS/UDP 三入口各跑一轮（UDP：`R:0:host/udp`）

**Step 2: 未启用回归**（无 DialAllow，上游行为钉子）：
- reverse SOCKS CONNECT 允许目标通
- reverse UDP 允许目标通
- SOCKS BIND → REP==0x07（上游 `commandNotSupported`）；ASSOCIATE → 0x07
- stdio/proxy 启动不报错（无策略时允许）——`NewClient` 成功即可

**Step 3: 重连+并发**：
- 重连：参考 `setup_test.go` 但**独立 ctx**（server 与 client 各自 context；切断 client 控制连接等待重连）→ 重连后允许通、拒绝仍拒
- 50 并发混合（30 允许 20 拒绝，goroutine+WaitGroup）→ 拒绝目标总 Accept==0，允许全部成功；`-race` 下通过

**Step 4:** `go test ./test/e2e/` 全绿 → **Step 5: 报告（不 commit）**

---

### Task 7: 全量门禁 + 清理上游发布自动化（⏱ 10:07 → 12-08 10:14，Approved，四门禁独立复现）

**Files:**
- Modify: `.github/workflows/ci.yml`（删除 `tags: ["v*"]` 触发与整个 `release` job（L54-160），保留 test/codespell；顶层 `permissions: contents: read` 保持）
- Delete: `.github/workflows/promote.yml`、`.github/goreleaser.yml`、`.github/ko-base.Dockerfile`

**Steps:**
1. 执行上述修改/删除（依据审查：tag push 会自动触发 GoReleaser、release published 会自动 promote——必须在**被 tag 的树**上不存在这些文件）
2. `go vet ./...` 零输出
3. `go test ./...` 全绿；`CGO_ENABLED=1 go test -race ./...` 全绿
4. `git diff v1.12.0 --stat -- server/` 输出为空（server 零改动硬验收）
5. `git status --short` 记录全部改动文件清单
6. 报告（不 commit）

---

### Task 8: 构建与发布资产 + 本地全链路验证（⏱ 10:14 → 12-08 10:35，四项修复后 Approved）

**Files:**
- Create: `scripts/build-all.sh`
- Create: `scripts/verify-macho.go`（`package main`，`debug/macho`：arm64 校验 LC_CODE_SIGNATURE=0x1d 唯一、SuperBlob 0xfade0cc0、CodeDirectory 0xfade0c02、flags&0x2（adhoc）、SHA256 逐页哈希、签名在文件尾；amd64 断言无签名）
- Create: `.github/workflows/release.yml`（workflow_dispatch 手动发布；放本分支供 review，**用户需另行把它提交到 master 默认分支**——写进 README/runbook）
- Modify: `README.md`（英文 "Dial policy" 小节 + Release 下载校验说明）

**release.yml 要点**（完整写出，不得省略）：`workflow_dispatch` inputs.tag；env 校验 `^v1\.12\.\d+-wx\.\d+$`；`permissions: contents: read` 顶层、上传 job `contents: write`；`actions/checkout`（钉 SHA，`persist-credentials: false`、ref=输入 tag、断言 HEAD==tag commit）；`setup-go`（钉 SHA，`go-version: 1.27.1`）+ `GOTOOLCHAIN=local` + 断言 `go env GOVERSION==go1.27.1`；`go mod download && go mod verify`；`go vet`；`CGO_ENABLED=1 go test ./...`；`CGO_ENABLED=1 go test -race ./...`；`scripts/build-all.sh`；`gh release create --verify-tag`（已存在则校验 7 资产名，任一已存在→失败退出）；上传后回读 7 个 URL 下载复验 sha256。第三方 action 全钉完整 commit SHA。

**build-all.sh**（完整脚本）：六目标循环 `CGO_ENABLED=0 GOOS= GOARCH= go build -trimpath -ldflags "-s -w -X github.com/jpillora/chisel/share.BuildVersion=${VERSION}"`（版本从 `git describe --exact-match --tags` 取，非精确 tag → fail）；产物入 `dist/`；逐个 `file` + `go version -m`（断言 GOOS/GOARCH/CGO_ENABLED=0/vcs.revision=HEAD/vcs.modified=false）；`go run scripts/verify-macho.go` 两 darwin 产物；**仅 linux/amd64 执行 `./dist/chisel_linux_amd64 --version` 断言等于版本串**；生成排序 `SHA256SUMS.txt`（`sha256sum` 标准两空格格式）。

**Steps:**
1. 写上述四件 + README 小节（英文，含语法表/语义/示例/`chmod +x`）
2. 本地跑 `VERSION=v1.12.0-wx.0-test bash scripts/build-all.sh`（版本临时钉死避免依赖未打的 tag；脚本支持 env 覆盖）→ 六产物 + 校验全过
3. 双目录重建逐字节一致（`dist2/` + `cmp` 全 six + SHA256SUMS 相同）
4. `git status` 记录；报告（不 commit）

---

## Self-Review 结论

- 设计 §5.1-§5.6 → Task 1-3；§4 三接入点 → Task 4-5；§8 测试矩阵 → Task 1-6 步骤；§7 产物/发布 → Task 8 + release.yml；§7.4 清理 → Task 7；§6 表逐条有对应断言（deny 通用文案 Task 4/5、脱敏 Task 2/3/5、UDP Accept 前拒绝 Task 4、plan 只含字面 IP Task 2）
- 类型一致性：`dialpolicy.Policy/Plan/DenyError/EscapeTarget`、`tunnel.Config.DialPolicy`、`client.Config.DialAllow/ResolveDialTargets` 各任务签名一致；`handleUDP(l, stream, hostPort, plan)` 在 Task 4 定义并被 Task 4 测试引用
- 无 TBD/占位；长测试清单以精确输入/期望表给出


## 执行耗时汇总

| Task | 开始 | 结束 | 耗时 | 备注 |
|---|---|---|---|---|
| 1 dialpolicy 解析/构建 | 12-08 02:22 | 12-08 08:20 | 358 分钟 | 62 测试；::1:5173:80 语义裁定 |
| 2 Plan/DialContext | 12-08 08:20 | 12-08 08:37 | 17 分钟 | 含 I-1 修复+复审 |
| 3 client 接线 | 12-08 08:37 | 12-08 08:49 | 12 分钟 | 六项二进制实证 |
| 4 tunnel TCP+UDP | 12-08 08:49 | 12-08 09:22 | 33 分钟 | F1 记收尾（终审裁决 defer） |
| 5 SOCKS per-channel | 12-08 09:22 | 12-08 09:42 | 20 分钟 | Rules 偏差经源码实证成立 |
| 6 DNS/rebinding/回归/并发 | 12-08 09:42 | 12-08 10:07 | 25 分钟 | Task3 ⚠️义务五分支闭环 |
| 7 门禁+清理发布自动化 | 12-08 10:07 | 12-08 10:14 | 7 分钟 | 四门禁独立复现 |
| 8 构建/发布资产 | 12-08 10:14 | 12-08 10:35 | 21 分钟 | 双轮构建逐字节一致；4 修复+复审 |
| 最终全分支 review | 12-08 10:35 | 12-08 10:44 | 9 分钟 | 7 项 fix / 其余 defer 裁决 |
| 收尾修复波 | 12-08 10:44 | 12-08 10:52 | 8 分钟 | 7/7 落地；终验四门禁复跑全绿 |
| **总计** | 12-08 02:22 | 12-08 10:52 | **约 510 分钟** | 全程零 commit |
