// Package dialpolicy 实现客户端拨号白名单：启动时把 dial-allow 条目解析成匹配器，
// 运行期对每个拨号目标（IP 字面量 + 端口）判定放行或拒绝。
// 零条目 = 未启用 = 上游原行为；任一条目非法则启动报错退出（fail-closed）。
// 条目语法（设计 §5.4）：关键字 loopback/local/server、裸 IP、[IPv6]、CIDR，
// 均可选 ":端口" 收窄——裸 IPv6 除外，它永远是完整地址条目（不带端口）。
package dialpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Logger 是策略所需的最低日志能力；任何带这两个方法的实现（如各处现成 logger）都可直接传入。
type Logger interface {
	Infof(format string, v ...any)
	Debugf(format string, v ...any)
}

// ResolveFunc 按 host 解析出全部 IP（IP 字符串切片）。
type ResolveFunc func(ctx context.Context, host string) ([]string, error)

// EnumerateFunc 枚举本机当前接口地址（只要求给地址本身，不带前缀）。
type EnumerateFunc func() ([]netip.Addr, error)

// dialContextFunc 是 DialPlan 的窄拨号依赖；nil 时使用零值 net.Dialer。
type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// nopLogger 在调用方未传日志时兜底，保证策略内部可直接调用。
type nopLogger struct{}

func (nopLogger) Infof(string, ...any)  {}
func (nopLogger) Debugf(string, ...any) {}

type entryKind int

const (
	kwLoopback entryKind = iota
	kwLocal
	kwServer
	kwPrefix
)

// entry 是一条解析后的白名单条目。
type entry struct {
	kind   entryKind
	prefix netip.Prefix // 仅 kwPrefix 时有效；构造时已 Masked()
	port   int          // 0 = 全端口
}

// Policy 是启用后的拨号白名单。未启用以 nil *Policy 表示。
type Policy struct {
	log           Logger
	entries       []entry
	serverAddrs   []netip.Addr    // "server" 启动展开结果（unmap 后）
	localSnapshot []netip.Addr    // "local" 启动快照（unmap、无 zone、无 link-local）
	resolve       ResolveFunc     // 运行期目标解析（dial.go 生成计划用；New 后恒非 nil）
	enumerate     EnumerateFunc   // 运行期复核用（New 后恒非 nil）
	dialContext   dialContextFunc // DialPlan 拨号依赖；nil 时用 net.Dialer
}

// New 解析 dial-allow 条目并构建策略。
//   - entries 为 nil 或空 → 返回 (nil, nil)，表示未启用；
//   - trim/跳过空段后零有效条目，或任一条目非法 → 返回非 nil error（fail-closed，调用方应退出）；
//   - 仅当条目含 "server" 时才解析 serverHost（resolve 为 nil 时用 net.DefaultResolver.LookupHost），
//     解析失败/结果为空/结果非 IP/带 zone/未指定地址 → 报错；
//   - 仅当条目含 "local" 时才枚举本机接口做启动快照（enumerate 为 nil 时用默认枚举），枚举失败 → 报错。
//
// 注入的 resolve / enumerate 除启动期外还会在运行期被调用（每次生成拨号计划时），
// 且多个目标请求可能并发到达——两者都必须并发安全（默认实现满足）。
func New(entries []string, serverHost string, log Logger, resolve ResolveFunc, enumerate EnumerateFunc) (*Policy, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if log == nil {
		log = nopLogger{}
	}
	if enumerate == nil {
		enumerate = defaultEnumerate
	}
	if resolve == nil {
		resolve = net.DefaultResolver.LookupHost
	}
	p := &Policy{log: log, resolve: resolve, enumerate: enumerate}

	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		e, err := parseEntry(s)
		if err != nil {
			return nil, fmt.Errorf("dial-allow: invalid entry %q: %w", raw, err)
		}
		p.entries = append(p.entries, e)
	}
	if len(p.entries) == 0 {
		return nil, fmt.Errorf("dial-allow: no valid entries after trimming whitespace (all entries were blank)")
	}

	if p.hasKind(kwServer) {
		addrs, err := expandServer(serverHost, resolve)
		if err != nil {
			return nil, err
		}
		p.serverAddrs = addrs
	}
	if p.hasKind(kwLocal) {
		addrs, err := enumerate()
		if err != nil {
			return nil, fmt.Errorf("dial-allow: enumerate local interfaces: %w", err)
		}
		p.localSnapshot = filterLocal(addrs)
	}

	log.Infof("[dial-policy] enabled with %d entries", len(p.entries))
	if len(p.serverAddrs) > 0 {
		log.Debugf("[dial-policy] server addrs: %v", p.serverAddrs)
	}
	if len(p.localSnapshot) > 0 {
		log.Debugf("[dial-policy] local snapshot: %v", p.localSnapshot)
	}
	return p, nil
}

// Enabled 报告策略是否启用；nil 接收者安全。
func (p *Policy) Enabled() bool {
	return p != nil && len(p.entries) > 0
}

func (p *Policy) hasKind(k entryKind) bool {
	return slices.ContainsFunc(p.entries, func(e entry) bool { return e.kind == k })
}

var (
	errInvalidAddress     = errors.New("invalid address")
	errAddressZone        = errors.New("zone not allowed")
	errAddressUnspecified = errors.New("unspecified address not allowed")
)

// normalizeAddr 把任何来源的 IP 统一成可安全匹配的字面地址。
// 顺序必须是 zone 拒绝 → Unmap → unspecified 拒绝：mapped unspecified
// 在 Unmap 前并不是 IsUnspecified，不能提前返回或漏掉第二次检查。
func normalizeAddr(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() {
		return netip.Addr{}, errInvalidAddress
	}
	if a.Zone() != "" {
		return netip.Addr{}, errAddressZone
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		return netip.Addr{}, errAddressUnspecified
	}
	return a, nil
}

// parseEntry 解析单条条目（s 必须已 trim、非空）。五步依次尝试：
// 关键字 → [v6][:port] → CIDR → 裸 IP → v4/v4CIDR 的 ":port" 形态。
func parseEntry(s string) (entry, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return entry{}, fmt.Errorf("empty entry")
	}
	// 1) 关键字：整词，或 keyword:port。CutPrefix 要求冒号紧跟关键字，
	//    所以 "localX" 不会命中 "local"（整词匹配由此保证）。
	for _, k := range []struct {
		name string
		kind entryKind
	}{{"loopback", kwLoopback}, {"local", kwLocal}, {"server", kwServer}} {
		if s == k.name {
			return entry{kind: k.kind}, nil
		}
		if rest, ok := strings.CutPrefix(s, k.name+":"); ok {
			port, err := parsePort(rest)
			if err != nil {
				return entry{}, err
			}
			return entry{kind: k.kind, port: port}, nil
		}
	}
	// 2) [v6] 或 [v6]:port——IPv6 带端口的唯一合法写法。
	if rest, ok := strings.CutPrefix(s, "["); ok {
		addrPart, after, found := strings.Cut(rest, "]")
		if !found {
			return entry{}, fmt.Errorf("missing ]")
		}
		a, err := netip.ParseAddr(addrPart)
		if err != nil {
			return entry{}, err
		}
		u, err := normalizeAddr(a)
		if err != nil {
			return entry{}, fmt.Errorf("%w in entry", err)
		}
		port := 0
		if after != "" {
			if !strings.HasPrefix(after, ":") {
				return entry{}, fmt.Errorf("unexpected text after ]: %q", after)
			}
			p, err := parsePort(after[1:])
			if err != nil {
				return entry{}, err
			}
			port = p
		}
		return entry{kind: kwPrefix, prefix: netip.PrefixFrom(u, u.BitLen()), port: port}, nil
	}
	// 3) CIDR（v4/v6）。ParsePrefix 自带拒绝 zone；
	//    "…:port" 形态会让 ParsePrefix 因 bits 段非法而失败，落到第 5 步处理。
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return entry{kind: kwPrefix, prefix: pfx.Masked()}, nil
	}
	// 4) 裸 IP（v4 或 v6）。裸 IPv6 永远是完整地址条目、无端口：
	//    "::1:5173" 是地址 ::1:5173，不是 "::1 限 5173 端口"；要限端口必须写 [::1]:5173。
	//    实测 "::1:5173:80" 等多组形态同样是合法裸 IPv6（= 0:0:0:0:0:1:5173:80），按设计 §5.4 接受。
	if a, err := netip.ParseAddr(s); err == nil {
		u, err := normalizeAddr(a)
		if err != nil {
			return entry{}, fmt.Errorf("%w in entry", err)
		}
		return entry{kind: kwPrefix, prefix: netip.PrefixFrom(u, u.BitLen())}, nil
	}
	// 5) v4:port / v4CIDR:port。合法裸 v6 已被第 4 步收走，不会到达这里。
	if host, portStr, ok := strings.Cut(s, ":"); ok {
		port, err := parsePort(portStr)
		if err != nil {
			return entry{}, fmt.Errorf("invalid entry %q: %w", s, err)
		}
		if pfx, err := netip.ParsePrefix(host); err == nil && pfx.Addr().Is4() {
			return entry{kind: kwPrefix, prefix: pfx.Masked(), port: port}, nil
		}
		if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
			u, err := normalizeAddr(a)
			if err != nil {
				return entry{}, err
			}
			return entry{kind: kwPrefix, prefix: netip.PrefixFrom(u, u.BitLen()), port: port}, nil
		}
		return entry{}, fmt.Errorf("invalid entry %q", s)
	}
	return entry{}, fmt.Errorf("invalid entry %q", s)
}

// parsePort 解析 1-65535 的十进制端口；拒绝空串、0、服务名、正负号。
// strconv.ParseUint 不接受符号，前导 0 视为普通十进制（"080" = 80）。
func parsePort(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("port must be decimal 1-65535")
	}
	return int(n), nil
}

// expandServer 解析 server host 并展开全部结果进快照；
// 结果为空/非 IP/带 zone/未指定地址一律报错（fail-closed，不回退）。
func expandServer(serverHost string, resolve ResolveFunc) ([]netip.Addr, error) {
	if serverHost == "" {
		return nil, fmt.Errorf(`dial-allow: entry "server" requires a server host, but it is empty`)
	}
	if resolve == nil {
		resolve = net.DefaultResolver.LookupHost
	}
	hosts, err := resolve(context.Background(), serverHost)
	if err != nil {
		return nil, fmt.Errorf("dial-allow: resolve server host %q: %w", serverHost, err)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("dial-allow: server host %q resolved to no addresses", serverHost)
	}
	addrs := make([]netip.Addr, 0, len(hosts))
	for _, h := range hosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("dial-allow: server host %q resolved to %q, not an IP: %w", serverHost, h, err)
		}
		u, nerr := normalizeAddr(a)
		if nerr != nil {
			return nil, fmt.Errorf("dial-allow: server host %q resolved to invalid address %q: %w", serverHost, h, nerr)
		}
		addrs = append(addrs, u)
	}
	return addrs, nil
}

// filterLocal 把接口枚举结果收敛为 local 快照：统一 normalizeAddr、排除 link-local。
// 无效、带 zone 或 Unmap 后为 unspecified 的来源地址一律丢弃（只收紧）。
// 排除 link-local 是因为其语义依赖接口 scope，本版不做 scope 级校验——
// 该理由对 v6（fe80::/10）与 v4（169.254/16）同样成立，netip 的
// IsLinkLocalUnicast 恰好覆盖两族，故一并排除（方向只收紧，符合 fail-closed）。
func filterLocal(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u, err := normalizeAddr(a)
		if err != nil || u.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, u)
	}
	return out
}

// defaultEnumerate 枚举本机全部接口地址，每个地址只取地址本身
// （等价 /32、/128），绝不取接口前缀——照收前缀等于放行整个网段。
func defaultEnumerate() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, ifc := range ifaces {
		aa, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range aa {
			s, _, _ := strings.Cut(a.String(), "/") // 只取 "/" 前的地址本身
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("parse local interface address %q: %w", s, err)
			}
			addrs = append(addrs, ip)
		}
	}
	return addrs, nil
}

// allows 报告 addr:port 是否被放行。addr 先 unmap 再比对。
// localNow 是本次连接重新枚举的本机**原始**结果：local 的生效集合 = 启动快照 ∩ localNow（只减不增）。
// localNow 会先做与快照一致的归一化（unmap、剥 zone、去 link-local）——否则原始形态
// （如 ::ffff:10.0.0.9）与快照里的 10.0.0.9 在 Addr.Compare 下不相等，交集恒为空。
// localNow 传 nil（运行期枚举失败按空处理）时 local 除 loopback 外全部失效（只收紧）。
func (p *Policy) allows(addr netip.Addr, port int, localNow []netip.Addr) bool {
	a := addr.Unmap()
	for _, e := range p.entries {
		if e.port != 0 && e.port != port {
			continue
		}
		switch e.kind {
		case kwLoopback:
			if a.IsLoopback() {
				return true
			}
		case kwLocal:
			if a.IsLoopback() {
				return true
			}
			if containsAddr(p.localSnapshot, a) && containsAddr(filterLocal(localNow), a) {
				return true
			}
		case kwServer:
			if containsAddr(p.serverAddrs, a) {
				return true
			}
		case kwPrefix:
			if e.prefix.Contains(a) {
				return true
			}
		}
	}
	return false
}

func containsAddr(addrs []netip.Addr, a netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(b netip.Addr) bool { return b.Compare(a) == 0 })
}
