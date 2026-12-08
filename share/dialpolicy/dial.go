package dialpolicy

// dial.go 实现"计划与受控拨号"：对每个目标请求生成只含已验证字面 IP 的不可变
// 拨号计划（Plan），并严格按计划拨号（DialContext/DialPlan），全程 fail-closed。
// 拒绝一律以 DenyError 表达——回给对端的文本恒为 "access denied"，详细原因只进本地日志。

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/jpillora/chisel/share/settings"
)

// dialTimeoutEnv 是拨号总预算的环境变量名。settings.EnvDuration 会自动加 CHISEL_
// 前缀，即实际读取 CHISEL_DIAL_TIMEOUT；未设置或非法时用 defaultDialTimeout。
const dialTimeoutEnv = "DIAL_TIMEOUT"

// defaultDialTimeout 是 DNS 解析 + 全部候选连接共享的总预算缺省值（设计 §4）。
const defaultDialTimeout = 30 * time.Second

// dialTimeout 读取拨号总预算。这是单个目标请求（一次解析 + 按计划逐候选拨号）
// 共享的总 deadline，不是每个候选各自的预算。
func dialTimeout() time.Duration {
	return settings.EnvDuration(dialTimeoutEnv, defaultDialTimeout)
}

// maxTargetLogBytes 是日志里不可信目标串的截断上限（字节）。
// 目标串由 server 可控的请求带来，先截断再转义，防止超长串刷爆日志。
const maxTargetLogBytes = 256

// DenyError 是策略拒绝的唯一错误形态。Error() 恒返回 "access denied"——这是回给
// 对端（server）的唯一文案，不泄露白名单条目、解析结果或拒绝原因；Detail 只供
// 本地日志/排查，绝不能进任何线上消息。
type DenyError struct {
	Detail string
}

// Error 恒返回通用安全文案。
func (e *DenyError) Error() string {
	return "access denied"
}

// Deny 构造一个拒绝错误。detail 只进本地日志，不回对端。
func Deny(detail string) *DenyError {
	return &DenyError{Detail: detail}
}

// deny 记录 deny 日志并返回 DenyError。target 经 SafeTarget 渲染（IP 字面量原样、
// hostname 只留 hmac 短摘要——目标串可能内嵌 server 反射的凭证，原文绝不进日志）；
// detail 必须是类别化原因（如 "resolve failed"）；如需携带动态片段，调用方必须先经
// EscapeTarget 转义再拼入，保证日志恒为单行、无裸控制字符。
func (p *Policy) deny(target, detail string) *DenyError {
	p.log.Infof("[dial-policy] denied %s: %s", SafeTarget(target), detail)
	return &DenyError{Detail: detail}
}

// EscapeTarget 把不可信目标串截断到 256 字节后按 %q 转义：换行、引号、不可打印
// 字符全部变成可见转义序列，保证日志单行，防止恶意 server 借目标串伪造日志行
// 或反射凭证内容（设计 §6 4.8）。
func EscapeTarget(s string) string {
	if len(s) > maxTargetLogBytes {
		s = s[:maxTargetLogBytes]
	}
	return strconv.Quote(s)
}

// Plan 是一次目标请求的拨号计划：只含已通过白名单的字面 IP 候选。计划不可变；
// deadline 是本次请求（解析 + 全部候选连接）共享的总预算到期时刻，随计划走，
// 使 SOCKS/UDP 等"先建计划、后拨号"的调用方与 Plan 的解析阶段共用同一份预算。
type Plan struct {
	Target   string       // 原始 host:port，仅供日志（调用方输出时必须 %q / EscapeTarget）
	Port     int          // 已验证的目标端口（1-65535）
	Addrs    []netip.Addr // 允许的字面 IP 候选，保持解析顺序；全部已 Unmap、无 zone
	deadline time.Time    // 总预算到期时刻（构造计划时 = now + dialTimeout()）
}

// Plan 解析目标 host:port 并生成拨号计划：
//   - host 为 IP 字面量 → 单候选，不解析（防 rebinding/TOCTOU）；
//   - host 为 hostname → 一次解析全部结果（用 New 时注入的 resolver）；
//   - 任一候选带 zone / 未指定地址 / 解析失败 / 结果为空 → 整体拒绝（不回退）；
//   - 逐候选与白名单比对（地址 + 端口），只保留允许的字面 IP；计划为空 → 拒绝。
//
// 未启用策略时调用 Plan 一律拒绝；调用方应先以 Enabled() 区分，未启用走上游原路径。
func (p *Policy) Plan(ctx context.Context, hostPort string) (*Plan, error) {
	if !p.Enabled() {
		return nil, Deny("policy not enabled")
	}
	// 总预算从计划生成时刻起算：DNS 与后续 DialPlan 共享（设计 §4）。
	// 调用方 ctx 若有更早的 deadline，WithDeadline 取更早者生效。
	deadline := time.Now().Add(dialTimeout())
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		p.log.Debugf("[dial-policy] split target %s: %s", EscapeTarget(hostPort), EscapeTarget(err.Error()))
		return nil, p.deny(hostPort, "split host:port failed")
	}
	if host == "" {
		return nil, p.deny(hostPort, "empty host")
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, p.deny(hostPort, "invalid port (must be decimal 1-65535)")
	}

	var candidates []netip.Addr
	if a, litErr := netip.ParseAddr(host); litErr == nil {
		u, nerr := normalizeAddr(a)
		if nerr != nil {
			detail := "target is invalid address"
			switch {
			case errors.Is(nerr, errAddressZone):
				detail = "target has zone"
			case errors.Is(nerr, errAddressUnspecified):
				detail = "target is unspecified address"
			}
			return nil, p.deny(hostPort, detail)
		}
		candidates = []netip.Addr{u}
	} else {
		hosts, rerr := p.resolve(ctx, host)
		if rerr != nil {
			p.log.Debugf("[dial-policy] resolve %s: %s", EscapeTarget(host), EscapeTarget(rerr.Error()))
			return nil, p.deny(hostPort, "resolve failed")
		}
		if len(hosts) == 0 {
			return nil, p.deny(hostPort, "resolved to no addresses")
		}
		candidates = make([]netip.Addr, 0, len(hosts))
		for _, h := range hosts {
			a, perr := netip.ParseAddr(h)
			if perr != nil {
				return nil, p.deny(hostPort, "resolved result is not an IP: "+EscapeTarget(h))
			}
			u, nerr := normalizeAddr(a)
			if nerr != nil {
				detail := "resolved result is invalid: " + EscapeTarget(nerr.Error())
				switch {
				case errors.Is(nerr, errAddressZone):
					detail = "resolved to zoned address"
				case errors.Is(nerr, errAddressUnspecified):
					detail = "resolved to unspecified address"
				}
				return nil, p.deny(hostPort, detail)
			}
			candidates = append(candidates, u)
		}
	}

	if cerr := ctx.Err(); cerr != nil {
		// 解析耗时超过总预算：按拒绝处理（fail closed），绝不带着过期预算拨号。
		return nil, p.deny(hostPort, "context deadline exceeded before dialing")
	}

	// 运行期复核 local（只减不增）；无 local 条目时不枚举。
	var localNow []netip.Addr
	if p.hasKind(kwLocal) {
		localNow = p.currentLocal()
	}
	allowed := make([]netip.Addr, 0, len(candidates))
	for _, a := range candidates {
		if p.allows(a, port, localNow) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		return nil, p.deny(hostPort, "no allowed addresses")
	}
	return &Plan{Target: hostPort, Port: port, Addrs: allowed, deadline: deadline}, nil
}

// RefreshPlan 为长寿命 UDP channel 上的一个全新 flow 刷新旧计划。
// 它只接受旧计划里已经解析并授权过的字面 IP：不做 DNS、不新增候选，
// 但会按当前策略与 current local 接口集合重新过滤，并生成新的每-flow deadline。
// 已撤回的候选被删除；旧计划无效或刷新后候选为空均 fail-closed。
func (p *Policy) RefreshPlan(ctx context.Context, previous *Plan) (*Plan, error) {
	if !p.Enabled() {
		return nil, Deny("policy not enabled")
	}
	if previous == nil {
		return nil, p.deny("", "nil refresh plan")
	}
	target := previous.Target
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, p.deny(target, "invalid refresh plan target")
	}
	port, err := parsePort(portText)
	if err != nil || port != previous.Port {
		return nil, p.deny(target, "invalid refresh plan port")
	}
	if len(previous.Addrs) == 0 {
		return nil, p.deny(target, "empty refresh plan")
	}
	if err := ctx.Err(); err != nil {
		return nil, p.deny(target, "context ended before refreshing plan")
	}

	deadline := time.Now().Add(dialTimeout())
	var localNow []netip.Addr
	if p.hasKind(kwLocal) {
		localNow = p.currentLocal()
	}
	allowed := make([]netip.Addr, 0, len(previous.Addrs))
	for _, candidate := range previous.Addrs {
		a, err := normalizeAddr(candidate)
		if err != nil {
			return nil, p.deny(target, "refresh plan contains invalid candidate")
		}
		if p.allows(a, previous.Port, localNow) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		return nil, p.deny(target, "no currently allowed addresses")
	}
	if err := ctx.Err(); err != nil || time.Now().After(deadline) {
		return nil, p.deny(target, "refresh plan deadline exceeded before dialing")
	}
	return &Plan{Target: target, Port: previous.Port, Addrs: allowed, deadline: deadline}, nil
}

// currentLocal 运行期重新枚举本机接口地址，供 local 条目做"只减不增"复核。
// 枚举失败按空集合处理：local 失去授权、loopback/server/显式条目不受影响（只收紧，不放宽）。
func (p *Policy) currentLocal() []netip.Addr {
	addrs, err := p.enumerate()
	if err != nil {
		p.log.Debugf("[dial-policy] enumerate local interfaces failed, local entries tighten: %s", EscapeTarget(err.Error()))
		return nil
	}
	return addrs
}

// 拨号 network 白名单的地址族过滤要求：any = 不过滤；4/6 = 只保留对应族候选。
const (
	familyAny = iota
	familyIPv4
	familyIPv6
)

// dialFamily 校验 network 是否在白名单（tcp/tcp4/tcp6/udp/udp4/udp6）内，
// 并返回地址族过滤要求。计划内候选全部已 Unmap，族判断等价于 Is4 的真值。
func dialFamily(network string) (int, bool) {
	switch network {
	case "tcp", "udp":
		return familyAny, true
	case "tcp4", "udp4":
		return familyIPv4, true
	case "tcp6", "udp6":
		return familyIPv6, true
	}
	return familyAny, false
}

// DialPlan 按既有计划逐候选拨号（TCP/UDP），供 UDP channel 与 SOCKS 等已持有
// 计划的调用方使用：
//   - network 必须在白名单内；4/6 后缀按族过滤候选，过滤后为空 → 拒绝；
//   - 全部候选共享计划内的总 deadline（计划构造时已起算，DNS 时间已计入）；
//   - 候选按计划顺序尝试，任一成功即成；单个候选失败继续下一个允许候选，
//     绝不回退到任何计划外地址；
//   - 连上即核对 RemoteAddr 与所拨候选一致，不等 → 关闭连接并按拒绝处理；
//   - 全部候选失败也按拒绝处理（真实报错只写本地日志，不回对端，防泄露白名单内容）。
func (p *Policy) DialPlan(ctx context.Context, network string, plan *Plan) (net.Conn, error) {
	if !p.Enabled() {
		return nil, Deny("policy not enabled")
	}
	if plan == nil {
		return nil, p.deny("", "nil dial plan")
	}
	family, ok := dialFamily(network)
	if !ok {
		return nil, p.deny(plan.Target, "network not allowed: "+EscapeTarget(network))
	}

	addrs := plan.Addrs
	if family != familyAny {
		filtered := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if family == familyIPv4 && !a.Is4() {
				continue
			}
			if family == familyIPv6 && a.Is4() {
				continue
			}
			filtered = append(filtered, a)
		}
		addrs = filtered
	}
	if len(addrs) == 0 {
		return nil, p.deny(plan.Target, "no allowed addresses match "+network)
	}

	dial := p.dialContext
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	var lastErr error
	for _, addr := range addrs {
		// 每候选一个子 context，deadline 都是计划的总预算到期时刻（共享，非各自一份）。
		cctx, cancel := context.WithDeadline(ctx, plan.deadline)
		literal := net.JoinHostPort(addr.String(), strconv.Itoa(plan.Port)) // v6 自动加括号
		conn, err := dial(cctx, network, literal)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if verr := p.verifyCandidate(plan.Target, conn, addr); verr != nil {
			// 复核是裁决：实际对端不是所拨候选 → 连接已关，整个请求按拒绝处理
			//（deny Info 日志已由 verifyCandidate 走统一出口记录，可审计）。
			return nil, verr
		}
		p.log.Debugf("[dial-policy] allowed %s via %s", SafeTarget(plan.Target), addr)
		return conn, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		p.log.Debugf("[dial-policy] dial budget exhausted for %s: %s", EscapeTarget(plan.Target), EscapeTarget(cerr.Error()))
	}
	if lastErr != nil {
		p.log.Debugf("[dial-policy] all %d allowed candidates failed for %s, last error: %s",
			len(addrs), EscapeTarget(plan.Target), EscapeTarget(lastErr.Error()))
	}
	return nil, p.deny(plan.Target, fmt.Sprintf("dial failed on all %d allowed candidates", len(addrs)))
}

// DialContext = Plan + DialPlan：先解析过滤生成计划，再按计划拨号。
// network 先校验（非法 network 不触发解析）；总预算覆盖解析与全部候选连接。
func (p *Policy) DialContext(ctx context.Context, network, hostPort string) (net.Conn, error) {
	if !p.Enabled() {
		return nil, Deny("policy not enabled")
	}
	if _, ok := dialFamily(network); !ok {
		return nil, p.deny(hostPort, "network not allowed: "+EscapeTarget(network))
	}
	plan, err := p.Plan(ctx, hostPort)
	if err != nil {
		return nil, err
	}
	return p.DialPlan(ctx, network, plan)
}

// verifyRemote 核对连接的实际对端地址是否就是所拨候选（Unmap 后按 Addr.Compare
// 全等比较）。不等或无法判定 → 关闭连接并返回 DenyError。纯核对，不记日志；
// 拒绝的统一 Info 日志由 verifyCandidate 的 deny 出口承担（设计 §5.6 第 7 步 + §6 4.8）。
func verifyRemote(conn net.Conn, want netip.Addr) *DenyError {
	ra := conn.RemoteAddr()
	var ip net.IP
	switch a := ra.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	default:
		conn.Close()
		return Deny(fmt.Sprintf("unsupported remote addr type %T", ra))
	}
	got, ok := netip.AddrFromSlice(ip)
	if !ok {
		conn.Close()
		return Deny("remote addr is not an IP")
	}
	got = got.Unmap()
	if got.Compare(want) != 0 {
		conn.Close()
		return Deny("remote addr mismatch: got " + got.String() + ", dialed " + want.String())
	}
	return nil
}

// verifyCandidate 核对连接的实际对端是否为所拨候选；verifyRemote 判不等/无法判定时
// 连接已被关闭，这里再把拒绝送入统一 deny 出口记录 Info 日志——所有拒绝（含复核
// 裁决）必须可审计，不得静默返回（设计 §5.6 第 7 步 + §6 4.8）。
func (p *Policy) verifyCandidate(target string, conn net.Conn, want netip.Addr) *DenyError {
	if verr := verifyRemote(conn, want); verr != nil {
		return p.deny(target, EscapeTarget(verr.Detail))
	}
	return nil
}
