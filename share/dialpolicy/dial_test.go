package dialpolicy

// dial_test.go 钉住"计划与受控拨号"的行为：解析+过滤生成计划、按计划逐候选拨号、
// RemoteAddr 复核、UDP 形态、族过滤与 network 白名单、日志脱敏、总 deadline fail-closed。
// 真实网络面用本地 net.Listen 的回环 listener；DNS 一律用注入 fake（不依赖外部 DNS）。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// planResolver 固定返回地址列表的解析 fake（保序）。
func planResolver(addrs ...string) ResolveFunc {
	return func(context.Context, string) ([]string, error) {
		return append([]string(nil), addrs...), nil
	}
}

// slowResolver 先睡 d 再返回地址的解析 fake，不感知 ctx 取消——
// 模拟真实 DNS 的不可中断窗口，用于钉总 deadline 的 fail-closed 行为。
func slowResolver(d time.Duration, addrs ...string) ResolveFunc {
	return func(context.Context, string) ([]string, error) {
		time.Sleep(d)
		return append([]string(nil), addrs...), nil
	}
}

// errResolver 恒返回错误的解析 fake。
func errResolver(err error) ResolveFunc {
	return func(context.Context, string) ([]string, error) { return nil, err }
}

// newTestPolicy 用注入 fake 构建已启用策略。
// enumerate 给空集——本文件条目只用 loopback/显式 IP/CIDR，不触 local 复核。
func newTestPolicy(t *testing.T, entries []string, resolve ResolveFunc) *Policy {
	t.Helper()
	p, err := New(entries, "", &fakeLogger{}, resolve, enumerateFake())
	if err != nil {
		t.Fatalf("New(%v): %v", entries, err)
	}
	if !p.Enabled() {
		t.Fatalf("New(%v) 得到未启用策略", entries)
	}
	return p
}

// mustDeny 断言 err 是 *DenyError 且 Error() 恒为通用文案，返回它以便检查 Detail。
func mustDeny(t *testing.T, err error, desc string) *DenyError {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: nil error, want *DenyError", desc)
	}
	var de *DenyError
	if !errors.As(err, &de) {
		t.Fatalf("%s: err = %v (%T), want *DenyError", desc, err, err)
	}
	if de.Error() != "access denied" {
		t.Errorf("%s: DenyError.Error() = %q, want 恒 %q（回对端安全文案）", desc, de.Error(), "access denied")
	}
	return de
}

// isDeny 报告 err 是否为策略拒绝。
func isDeny(err error) bool {
	var de *DenyError
	return errors.As(err, &de)
}

// mustPlan 断言 Plan 成功并返回计划。
func mustPlan(t *testing.T, p *Policy, hostPort string) *Plan {
	t.Helper()
	plan, err := p.Plan(context.Background(), hostPort)
	if err != nil {
		t.Fatalf("Plan(%q): %v", hostPort, err)
	}
	return plan
}

// echoTCP 起真实 TCP echo 服务，返回 listener 与 Accept 计数。
func echoTCP(t *testing.T, addr string) (net.Listener, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go echoCopy(c)
		}
	}()
	return l, &n
}

// echoUDP 起真实 UDP echo 服务，返回 PacketConn。
func echoUDP(t *testing.T, addr string) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("listen packet %s: %v", addr, err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, ra, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(buf[:n], ra); err != nil {
				return
			}
		}
	}()
	return pc
}

// echoCopy 把连接上收到的字节原样写回，直到对端关闭或出错。
func echoCopy(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 4096)
	for {
		n, rerr := c.Read(buf)
		if n > 0 {
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// roundtrip 断言 conn 能在 2 秒内把 payload 原样送回。
func roundtrip(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo 回读 = %q, want %q", got, payload)
	}
}

func TestPlanMixedResolution(t *testing.T) {
	spy := &resolveSpy{addrs: []string{"127.0.0.1", "127.0.0.2"}}
	p := newTestPolicy(t, []string{"127.0.0.1"}, spy.resolve)
	plan, err := p.Plan(context.Background(), "mixed.example:80")
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Port != 80 {
		t.Errorf("plan.Port = %d, want 80", plan.Port)
	}
	if plan.Target != "mixed.example:80" {
		t.Errorf("plan.Target = %q, want 原始目标串", plan.Target)
	}
	if len(plan.Addrs) != 1 || plan.Addrs[0].Compare(mustAddr(t, "127.0.0.1")) != 0 {
		t.Errorf("plan.Addrs = %v, want [127.0.0.1]（127.0.0.2 被白名单滤掉，顺序保持解析序）", plan.Addrs)
	}
	t.Run("literal-skips-resolve", func(t *testing.T) {
		// IP 字面量不解析（防 rebinding/TOCTOU）；fake 若被误走，计划会被带成空
		spy := &resolveSpy{addrs: []string{"9.9.9.9"}}
		p := newTestPolicy(t, []string{"loopback"}, spy.resolve)
		plan, err := p.Plan(context.Background(), "127.0.0.1:80")
		if err != nil {
			t.Fatalf("Plan(字面量): %v", err)
		}
		if len(plan.Addrs) != 1 || plan.Addrs[0].Compare(mustAddr(t, "127.0.0.1")) != 0 {
			t.Errorf("plan.Addrs = %v, want [127.0.0.1]", plan.Addrs)
		}
		if spy.calls != 0 {
			t.Errorf("IP 字面量不应触发解析, resolve 调用 %d 次", spy.calls)
		}
	})
}

func TestPlanAllDenied(t *testing.T) {
	p := newTestPolicy(t, []string{"10.0.0.0/24"}, planResolver("127.0.0.1", "127.0.0.2"))
	plan, err := p.Plan(context.Background(), "h.example:80")
	if plan != nil {
		t.Errorf("全拒绝时 plan = %v, want nil", plan)
	}
	de := mustDeny(t, err, "全部候选不在白名单")
	if de.Detail == "" {
		t.Errorf("Detail 为空, want 类别化原因供本地排查")
	}
}

func TestPlanResolveFailure(t *testing.T) {
	t.Run("resolve-error", func(t *testing.T) {
		p := newTestPolicy(t, []string{"loopback"}, errResolver(errors.New("dns boom")))
		_, err := p.Plan(context.Background(), "h.example:80")
		mustDeny(t, err, "解析失败整体拒绝（不回退）")
	})
	t.Run("resolve-empty", func(t *testing.T) {
		p := newTestPolicy(t, []string{"loopback"}, planResolver())
		_, err := p.Plan(context.Background(), "h.example:80")
		mustDeny(t, err, "解析结果为空整体拒绝")
	})
}

func TestPlanEmptyHost(t *testing.T) {
	p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))
	for _, target := range []string{"127.0.0.1", "justhost", ":80"} {
		_, err := p.Plan(context.Background(), target)
		mustDeny(t, err, fmt.Sprintf("目标 %q 无 host 段", target))
	}
}

func TestPlanBadPort(t *testing.T) {
	p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))
	for _, target := range []string{"h.example:http", "h.example:0", "h.example:99999", "h.example:65536", "h.example:", "h.example:-1"} {
		_, err := p.Plan(context.Background(), target)
		mustDeny(t, err, fmt.Sprintf("目标 %q 端口非法", target))
	}
}

func TestPlanUnspecifiedAndZone(t *testing.T) {
	t.Run("literal", func(t *testing.T) {
		// 字面量目标带 zone / 未指定地址直接拒绝；resolve 为 nil（默认 resolver）也不会被触发
		p := newTestPolicy(t, []string{"loopback"}, nil)
		for _, target := range []string{"0.0.0.0:80", "[::]:80", "[fe80::1%eth0]:80"} {
			_, err := p.Plan(context.Background(), target)
			mustDeny(t, err, fmt.Sprintf("字面量目标 %q", target))
		}
	})
	t.Run("resolved", func(t *testing.T) {
		// 解析结果含带 zone / 未指定地址 → 整体拒绝，不回退到其余候选
		for _, bad := range []string{"0.0.0.0", "fe80::1%eth0", "::"} {
			p := newTestPolicy(t, []string{"loopback"}, planResolver(bad))
			_, err := p.Plan(context.Background(), "h.example:80")
			mustDeny(t, err, fmt.Sprintf("解析结果 %q", bad))
		}
	})
	t.Run("mapped-unspecified-literal", func(t *testing.T) {
		p := newTestPolicy(t, []string{"0.0.0.0/0"}, nil)
		_, err := p.Plan(context.Background(), "[::ffff:0.0.0.0]:80")
		mustDeny(t, err, "mapped unspecified 字面目标必须在 Unmap 后拒绝")
	})
	t.Run("mapped-unspecified-resolved", func(t *testing.T) {
		p := newTestPolicy(t, []string{"0.0.0.0/0"}, planResolver("::ffff:0.0.0.0"))
		_, err := p.Plan(context.Background(), "mapped.example:80")
		mustDeny(t, err, "mapped unspecified DNS 结果必须在 Unmap 后拒绝")
	})
}

func TestMappedV6MatchesV4Rule(t *testing.T) {
	p := newTestPolicy(t, []string{"127.0.0.0/8"}, planResolver("::ffff:127.0.0.1"))
	plan, err := p.Plan(context.Background(), "mapped.example:443")
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Addrs) != 1 || plan.Addrs[0].Compare(mustAddr(t, "127.0.0.1")) != 0 {
		t.Fatalf("plan.Addrs = %v, want [127.0.0.1]（v4-mapped 应 Unmap 后比对并入计划）", plan.Addrs)
	}
	if !plan.Addrs[0].Is4() {
		t.Errorf("计划里的地址仍是 mapped 形态, want 纯 v4")
	}
}

func TestRefreshPlanRefreshesDeadlineWithoutDNS(t *testing.T) {
	t.Setenv("CHISEL_DIAL_TIMEOUT", "2s")
	spy := &resolveSpy{addrs: []string{"127.0.0.1"}}
	p := newTestPolicy(t, []string{"loopback"}, spy.resolve)
	previous := mustPlan(t, p, "refresh.example:80")
	previous.deadline = time.Now().Add(-time.Hour)
	beforeResolve := spy.calls
	before := time.Now()
	fresh, err := p.RefreshPlan(context.Background(), previous)
	if err != nil {
		t.Fatalf("RefreshPlan with an expired old deadline must succeed: %v", err)
	}
	if fresh == previous {
		t.Error("RefreshPlan returned the old plan, want a fresh immutable plan")
	}
	if !fresh.deadline.After(before.Add(time.Second)) {
		t.Errorf("fresh deadline = %s, want a new per-flow budget after %s", fresh.deadline, before.Add(time.Second))
	}
	if spy.calls != beforeResolve {
		t.Errorf("RefreshPlan made %d DNS calls, want zero", spy.calls-beforeResolve)
	}
}

func TestRefreshPlanFreshDeadlineAfterBudgetExpiry(t *testing.T) {
	// 对照上面"人工回拨 deadline"的形态：这里让原预算真实地按钟表时间过期——
	// 旧计划的预算睡完后，刷新仍须成功并给出全新的未来预算（长寿命 UDP channel
	// 不能因为旧预算耗尽而进入永久拒绝的死状态）。
	t.Setenv("CHISEL_DIAL_TIMEOUT", "50ms")
	spy := &resolveSpy{addrs: []string{"127.0.0.1"}}
	p := newTestPolicy(t, []string{"loopback"}, spy.resolve)
	previous := mustPlan(t, p, "sleepy.example:80")
	time.Sleep(80 * time.Millisecond) // 原 50ms 预算真实过期
	before := time.Now()
	fresh, err := p.RefreshPlan(context.Background(), previous)
	if err != nil {
		t.Fatalf("RefreshPlan after the old budget truly expired: %v", err)
	}
	if !fresh.deadline.After(before) {
		t.Errorf("fresh deadline = %s, want a future budget after %s", fresh.deadline, before)
	}
	if spy.calls != 1 {
		t.Errorf("resolve calls = %d, want 1 (only the initial Plan; refresh must not do DNS)", spy.calls)
	}
}

func TestRefreshPlanRevalidatesCurrentLocal(t *testing.T) {
	a, b, c := mustAddr(t, "192.0.2.10"), mustAddr(t, "192.0.2.11"), mustAddr(t, "192.0.2.12")
	current := []netip.Addr{a, b}
	enumerations := 0
	enumerate := func() ([]netip.Addr, error) {
		enumerations++
		return append([]netip.Addr(nil), current...), nil
	}
	spy := &resolveSpy{addrs: []string{a.String(), b.String(), c.String()}}
	p, err := New([]string{"local"}, "", &fakeLogger{}, spy.resolve, enumerate)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	previous := mustPlan(t, p, "local.example:80")
	current = []netip.Addr{b, c}
	beforeResolve, beforeEnumerate := spy.calls, enumerations
	fresh, err := p.RefreshPlan(context.Background(), previous)
	if err != nil {
		t.Fatalf("RefreshPlan: %v", err)
	}
	if len(fresh.Addrs) != 1 || fresh.Addrs[0].Compare(b) != 0 {
		t.Errorf("fresh.Addrs = %v, want only %s: withdrawn A dropped and new C never added", fresh.Addrs, b)
	}
	if spy.calls != beforeResolve {
		t.Errorf("RefreshPlan re-resolved hostname: %d extra calls", spy.calls-beforeResolve)
	}
	if enumerations != beforeEnumerate+1 {
		t.Errorf("RefreshPlan enumerations = %d, want exactly one", enumerations-beforeEnumerate)
	}
	current = []netip.Addr{c}
	if _, err := p.RefreshPlan(context.Background(), previous); !isDeny(err) {
		t.Errorf("RefreshPlan after every old local address was withdrawn err = %v, want DenyError", err)
	}
}

func TestRefreshPlanEnumerationFailureKeepsOnlyLoopback(t *testing.T) {
	local := mustAddr(t, "192.0.2.10")
	current := []netip.Addr{local}
	var enumErr error
	p, err := New([]string{"local"}, "", &fakeLogger{}, planResolver(local.String(), "127.0.0.1"), func() ([]netip.Addr, error) {
		return append([]netip.Addr(nil), current...), enumErr
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	previous := mustPlan(t, p, "local.example:80")
	enumErr = errors.New("interfaces unavailable")
	fresh, err := p.RefreshPlan(context.Background(), previous)
	if err != nil {
		t.Fatalf("RefreshPlan: %v", err)
	}
	if len(fresh.Addrs) != 1 || !fresh.Addrs[0].IsLoopback() {
		t.Errorf("fresh.Addrs = %v, want loopback only after local enumeration failure", fresh.Addrs)
	}
}

func TestRefreshPlanExplicitEntriesSkipEnumeration(t *testing.T) {
	enumerations := 0
	p, err := New([]string{"192.0.2.10"}, "", &fakeLogger{}, nil, func() ([]netip.Addr, error) {
		enumerations++
		return nil, errors.New("must not be called")
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	previous := mustPlan(t, p, "192.0.2.10:80")
	if _, err := p.RefreshPlan(context.Background(), previous); err != nil {
		t.Fatalf("explicit IP authorization must not depend on interface enumeration: %v", err)
	}
	if enumerations != 0 {
		t.Errorf("explicit-only policy enumerated interfaces %d times, want zero", enumerations)
	}
}

func TestRefreshPlanRejectsInvalidPlans(t *testing.T) {
	p := newTestPolicy(t, []string{"loopback"}, nil)
	validAddr := mustAddr(t, "127.0.0.1")
	for _, tc := range []struct {
		name string
		plan *Plan
	}{
		{name: "nil"},
		{name: "empty-target", plan: &Plan{Port: 80, Addrs: []netip.Addr{validAddr}}},
		{name: "invalid-port", plan: &Plan{Target: "h:0", Addrs: []netip.Addr{validAddr}}},
		{name: "port-mismatch", plan: &Plan{Target: "h:81", Port: 80, Addrs: []netip.Addr{validAddr}}},
		{name: "empty-candidates", plan: &Plan{Target: "h:80", Port: 80}},
		{name: "invalid-candidate", plan: &Plan{Target: "h:80", Port: 80, Addrs: []netip.Addr{{}}}},
		{name: "zoned-candidate", plan: &Plan{Target: "h:80", Port: 80, Addrs: []netip.Addr{mustAddr(t, "fe80::1%eth0")}}},
		{name: "mapped-unspecified", plan: &Plan{Target: "h:80", Port: 80, Addrs: []netip.Addr{mustAddr(t, "::ffff:0.0.0.0")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if fresh, err := p.RefreshPlan(context.Background(), tc.plan); !isDeny(err) || fresh != nil {
				t.Errorf("RefreshPlan = (%v, %v), want (nil, DenyError)", fresh, err)
			}
		})
	}
}

func TestLocalPlanProductionPath(t *testing.T) {
	a, b, c := mustAddr(t, "192.0.2.10"), mustAddr(t, "192.0.2.11"), mustAddr(t, "192.0.2.12")
	current := []netip.Addr{a, b}
	var enumErr error
	enumerations := 0
	enumerate := func() ([]netip.Addr, error) {
		enumerations++
		return append([]netip.Addr(nil), current...), enumErr
	}
	p, err := New([]string{"local"}, "", &fakeLogger{}, nil, enumerate)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if enumerations != 1 {
		t.Fatalf("startup enumerations = %d, want one", enumerations)
	}
	assertEnumerations := func(want int) {
		t.Helper()
		if enumerations != want {
			t.Fatalf("enumerations = %d, want %d (exactly one per local Plan)", enumerations, want)
		}
	}
	mustPlan(t, p, a.String()+":80")
	assertEnumerations(2)
	current = []netip.Addr{b}
	_, err = p.Plan(context.Background(), a.String()+":80")
	mustDeny(t, err, "local address withdrawn from current interfaces")
	assertEnumerations(3)
	mustPlan(t, p, b.String()+":80")
	assertEnumerations(4)
	current = []netip.Addr{b, c}
	_, err = p.Plan(context.Background(), c.String()+":80")
	mustDeny(t, err, "new current address absent from startup snapshot")
	assertEnumerations(5)
	enumErr = errors.New("enumeration failed")
	_, err = p.Plan(context.Background(), b.String()+":80")
	mustDeny(t, err, "current enumeration failure tightens non-loopback local")
	assertEnumerations(6)
	mustPlan(t, p, "127.0.0.1:80")
	assertEnumerations(7)

	explicitEnumerations := 0
	explicit, err := New([]string{c.String()}, "", &fakeLogger{}, nil, func() ([]netip.Addr, error) {
		explicitEnumerations++
		return nil, errors.New("must not be called")
	})
	if err != nil {
		t.Fatalf("New explicit: %v", err)
	}
	mustPlan(t, explicit, c.String()+":80")
	if explicitEnumerations != 0 {
		t.Errorf("Plan without local enumerated interfaces %d times, want zero", explicitEnumerations)
	}
}

func TestDialRetriesAllowedCandidates(t *testing.T) {
	// 第一个允许候选：先占端口再关掉 = 该端口无监听
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l1.Addr().(*net.TCPAddr).Port
	l1.Close()
	// 测试有效性前提：该端口确实拒连
	if c, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); derr == nil {
		c.Close()
		t.Fatalf("127.0.0.1:%d 竟可连, 测试前提失效", port)
	}
	// 不允许的 127.0.0.3 也监听同端口：若实现错误回退到计划外地址，这里计数必 >0
	_, deniedCnt := echoTCP(t, fmt.Sprintf("127.0.0.3:%d", port))
	_, allowedCnt := echoTCP(t, fmt.Sprintf("127.0.0.2:%d", port))

	p := newTestPolicy(t, []string{"127.0.0.1", "127.0.0.2"}, planResolver("127.0.0.1", "127.0.0.3", "127.0.0.2"))
	conn, err := p.DialContext(context.Background(), "tcp", "dual.example:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if ra := conn.RemoteAddr().(*net.TCPAddr); ra.IP.String() != "127.0.0.2" {
		t.Errorf("落在 %v, want 127.0.0.2（第一个允许候选失败后继续下一个允许候选）", ra)
	}
	roundtrip(t, conn, "retry-ok")
	if allowedCnt.Load() == 0 {
		t.Errorf("允许候选 127.0.0.2 未被服务端 Accept")
	}
	if deniedCnt.Load() != 0 {
		t.Errorf("计划外地址 127.0.0.3 被接触, Accept=%d（失败绝不回退到不允许地址）", deniedCnt.Load())
	}
}

func TestDialDeniedZeroContact(t *testing.T) {
	l, cnt := echoTCP(t, "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	p := newTestPolicy(t, []string{"10.0.0.0/24"}, planResolver("127.0.0.1"))
	_, err := p.DialContext(context.Background(), "tcp", "evil.example:"+strconv.Itoa(port))
	mustDeny(t, err, "目标已监听但不在白名单")
	time.Sleep(50 * time.Millisecond) // 给可能存在的错误连接路径留窗口
	if got := cnt.Load(); got != 0 {
		t.Errorf("拒绝路径接触了目标服务, Accept=%d, want 0（目标零字节零连接）", got)
	}
}

func TestDialMappedUnspecifiedZeroContact(t *testing.T) {
	l, accepts := echoTCP(t, "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	p := newTestPolicy(t, []string{"0.0.0.0/0"}, nil)
	target := net.JoinHostPort("::ffff:0.0.0.0", strconv.Itoa(port))
	conn, err := p.DialContext(context.Background(), "tcp", target)
	if err == nil {
		conn.Close()
		t.Error("DialContext(mapped unspecified) succeeded, want pre-dial denial")
	}
	time.Sleep(50 * time.Millisecond)
	if got := accepts.Load(); got != 0 {
		t.Errorf("mapped unspecified TCP target accepted %d connections, want zero target contact", got)
	}
}

func TestRemoteAddrVerify(t *testing.T) {
	l, _ := echoTCP(t, "127.0.0.1:0")
	addr := l.Addr().String()
	lg := &fakeLogger{}
	p, err := New([]string{"loopback"}, "", lg, planResolver("127.0.0.1"), enumerateFake())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t.Run("match", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if verr := p.verifyCandidate("ok.example:80", c, mustAddr(t, "127.0.0.1")); verr != nil {
			t.Errorf("实际对端与所拨候选一致, verify = %v, want nil", verr)
		}
		for _, s := range lg.infos {
			if strings.Contains(s, "denied") {
				t.Errorf("match 路径不应产生 deny 日志: %q", s)
			}
		}
	})
	t.Run("mismatch-closes-and-denies", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		de := mustDeny(t, p.verifyCandidate("target.example:80", c, mustAddr(t, "127.0.0.2")), "对端与所拨候选不等")
		if de.Detail == "" {
			t.Errorf("Detail 为空, want 含不等诊断")
		}
		// verify 不等应已关闭连接：对已关连接 Write 立即报错
		if _, err := c.Write([]byte("x")); err == nil {
			t.Errorf("verify 不等后连接应已关闭, Write 竟成功")
		} else if !strings.Contains(err.Error(), "closed") {
			t.Errorf("Write err = %v, want 连接已关闭类错误", err)
		}
		c.Close()
		// 统一 deny 出口：拒绝必须可审计——infos 含该 deny 行（目标经 SafeTarget
		// 只留 hmac 短摘要，原文不可见 + 不等原因）
		found := false
		for _, s := range lg.infos {
			if strings.Contains(s, "denied") &&
				strings.Contains(s, "hmac=") &&
				!strings.Contains(s, "target.example") &&
				strings.Contains(s, "mismatch") {
				found = true
			}
		}
		if !found {
			t.Errorf("mismatch 拒绝未走统一 deny 出口记录 Info 日志, infos=%v", lg.infos)
		}
	})
}

func TestUDPPlanDial(t *testing.T) {
	pc := echoUDP(t, "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))
	plan := mustPlan(t, p, "u.example:"+strconv.Itoa(port))
	conn, err := p.DialPlan(context.Background(), "udp", plan)
	if err != nil {
		t.Fatalf("DialPlan(udp): %v", err)
	}
	defer conn.Close()
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		t.Fatalf("DialPlan(udp) 返回 %T, want *net.UDPConn", conn)
	}
	if ra := uc.RemoteAddr().(*net.UDPAddr); ra.Port != port || ra.IP.String() != "127.0.0.1" {
		t.Errorf("RemoteAddr = %v, want 127.0.0.1:%d", ra, port)
	}
	roundtrip(t, uc, "ping-udp")
}

type staticRemoteConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *staticRemoteConn) RemoteAddr() net.Addr { return c.remote }
func (c *staticRemoteConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestDialPlanUDPRejectsMismatchedRemote(t *testing.T) {
	p := newTestPolicy(t, []string{"loopback"}, nil)
	plan := mustPlan(t, p, "127.0.0.1:9999")
	local, peer := net.Pipe()
	defer peer.Close()
	injected := &staticRemoteConn{
		Conn:   local,
		remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9999},
	}
	p.dialContext = func(context.Context, string, string) (net.Conn, error) {
		return injected, nil
	}
	conn, err := p.DialPlan(context.Background(), "udp", plan)
	if conn != nil {
		conn.Close()
		t.Error("DialPlan returned a connection whose RemoteAddr differs from the candidate")
	}
	mustDeny(t, err, "production UDP DialPlan RemoteAddr mismatch")
	if !injected.closed.Load() {
		t.Error("mismatched UDP connection was not closed")
	}
}

func TestLogRedaction(t *testing.T) {
	lg := &fakeLogger{}
	p, err := New([]string{"loopback"}, "", lg, planResolver("10.9.9.9"), enumerateFake())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	target := "evil\nAUTH secret:80"
	_, perr := p.Plan(context.Background(), target)
	mustDeny(t, perr, "非白名单目标")
	var denyLine string
	for _, s := range lg.infos {
		if strings.Contains(s, "denied") {
			denyLine = s
		}
	}
	if denyLine == "" {
		t.Fatalf("没有 deny 日志, infos=%v", lg.infos)
	}
	//新契约（设计 §6 4.8）：hostname 目标只以 SafeTarget 的 hmac 短摘要形态出现，
	//原文（无论裸的还是 %q 转义的）都不进日志——目标串可能内嵌 server 反射的凭证
	if !strings.Contains(denyLine, "hmac=") {
		t.Errorf("deny 日志未用 SafeTarget 的 hmac 形态渲染目标: got %q", denyLine)
	}
	for _, fragment := range []string{"evil", "AUTH secret", strconv.Quote(target), "\n"} {
		if strings.Contains(denyLine, fragment) {
			t.Errorf("deny 日志泄露目标原文片段 %q: got %q", fragment, denyLine)
		}
	}
	for _, s := range append(append([]string(nil), lg.infos...), lg.debugs...) {
		if strings.Contains(s, "\n") {
			t.Errorf("日志含裸换行: %q", s)
		}
	}
}

func TestDeadlineShared(t *testing.T) {
	t.Run("resolve-past-deadline-denied", func(t *testing.T) {
		p := newTestPolicy(t, []string{"loopback"}, slowResolver(50*time.Millisecond, "127.0.0.1"))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		_, err := p.Plan(ctx, "slow.example:80")
		mustDeny(t, err, "解析睡过 ctx deadline, fail closed")
	})
	t.Run("within-deadline-succeeds", func(t *testing.T) {
		// 对照：同样 50ms 解析、无紧迫 deadline 时应成功——证明上面的拒绝确由 deadline 驱动
		p := newTestPolicy(t, []string{"loopback"}, slowResolver(50*time.Millisecond, "127.0.0.1"))
		plan, err := p.Plan(context.Background(), "slow.example:80")
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		if len(plan.Addrs) != 1 {
			t.Errorf("plan.Addrs = %v, want [127.0.0.1]", plan.Addrs)
		}
	})
}

func TestDialUsesRemainingPlanBudget(t *testing.T) {
	const budget = 250 * time.Millisecond
	t.Setenv("CHISEL_DIAL_TIMEOUT", budget.String())
	p := newTestPolicy(t, []string{"loopback"}, slowResolver(150*time.Millisecond, "127.0.0.1"))
	started := time.Now()
	var elapsedBeforeDial, remaining time.Duration
	var hasDeadline bool
	p.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		elapsedBeforeDial = time.Since(started)
		deadline, ok := ctx.Deadline()
		hasDeadline = ok
		if ok {
			remaining = time.Until(deadline)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	_, err := p.DialContext(context.Background(), "tcp", "shared-budget.example:80")
	mustDeny(t, err, "injected dial waits for the shared plan deadline")
	if !hasDeadline {
		t.Fatal("dial context has no deadline")
	}
	// DNS consumed roughly 150ms. The dial must see only the remainder,
	// not a fresh 250ms budget. A 50ms margin absorbs normal scheduling.
	maxRemaining := budget - elapsedBeforeDial + 50*time.Millisecond
	if remaining <= 0 || remaining > maxRemaining {
		t.Errorf("dial saw remaining=%s after DNS elapsed=%s; want 0 < remaining <= %s (shared budget)",
			remaining, elapsedBeforeDial, maxRemaining)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Errorf("short deterministic deadline test took %s, want near 250ms", elapsed)
	}
}

func TestDialTimeoutEnv(t *testing.T) {
	t.Run("env-shortens-total-budget", func(t *testing.T) {
		t.Setenv("CHISEL_DIAL_TIMEOUT", "50ms")
		p := newTestPolicy(t, []string{"loopback"}, slowResolver(150*time.Millisecond, "127.0.0.1"))
		_, err := p.Plan(context.Background(), "slow.example:80")
		mustDeny(t, err, "总预算被 env 缩到 50ms, 150ms 解析必超时")
	})
	t.Run("env-bounds-dialing", func(t *testing.T) {
		t.Setenv("CHISEL_DIAL_TIMEOUT", "100ms")
		p := newTestPolicy(t, []string{"10.0.0.0/8"}, planResolver("10.255.255.1"))
		start := time.Now()
		_, err := p.DialContext(context.Background(), "tcp", "unreachable.example:59999")
		mustDeny(t, err, "不可达候选应在总预算内放弃")
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("耗时 %v, want 在 100ms 总预算附近（默认 30s 不该生效）", elapsed)
		}
	})
}

func TestDialPlanFamilyFilter(t *testing.T) {
	t.Run("tcp4-skips-v6-candidate", func(t *testing.T) {
		l, cnt := echoTCP(t, "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		p := newTestPolicy(t, []string{"loopback"}, planResolver("::1", "127.0.0.1"))
		plan := mustPlan(t, p, "dual.example:"+strconv.Itoa(port))
		if len(plan.Addrs) != 2 || plan.Addrs[0].String() != "::1" || plan.Addrs[1].String() != "127.0.0.1" {
			t.Fatalf("plan.Addrs = %v, want [::1 127.0.0.1]（保序）", plan.Addrs)
		}
		conn, err := p.DialPlan(context.Background(), "tcp4", plan)
		if err != nil {
			t.Fatalf("DialPlan(tcp4): %v", err)
		}
		defer conn.Close()
		if ra := conn.RemoteAddr().(*net.TCPAddr); ra.IP.String() != "127.0.0.1" {
			t.Errorf("落在 %v, want 127.0.0.1（::1 候选被族过滤跳过）", ra)
		}
		roundtrip(t, conn, "family-tcp4")
		if cnt.Load() == 0 {
			t.Errorf("v4 echo 未被 Accept")
		}
	})
	t.Run("udp4-dials-v4", func(t *testing.T) {
		pc := echoUDP(t, "127.0.0.1:0")
		port := pc.LocalAddr().(*net.UDPAddr).Port
		p := newTestPolicy(t, []string{"loopback"}, planResolver("::1", "127.0.0.1"))
		plan := mustPlan(t, p, "dual.example:"+strconv.Itoa(port))
		conn, err := p.DialPlan(context.Background(), "udp4", plan)
		if err != nil {
			t.Fatalf("DialPlan(udp4): %v", err)
		}
		defer conn.Close()
		if _, ok := conn.(*net.UDPConn); !ok {
			t.Fatalf("返回 %T, want *net.UDPConn", conn)
		}
		if ra := conn.RemoteAddr().(*net.UDPAddr); ra.IP.String() != "127.0.0.1" {
			t.Errorf("落在 %v, want 127.0.0.1（::1 被族过滤跳过）", ra)
		}
		roundtrip(t, conn, "family-udp4")
	})
	t.Run("family-without-candidates-denied", func(t *testing.T) {
		// 计划里只有 v4；tcp6/udp6 族过滤后为空 → 拒绝且零接触（不依赖本机 ::1 是否存在）
		p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))
		plan := mustPlan(t, p, "v4only.example:80")
		for _, network := range []string{"tcp6", "udp6"} {
			_, err := p.DialPlan(context.Background(), network, plan)
			mustDeny(t, err, fmt.Sprintf("%s 对纯 v4 计划", network))
		}
	})
}

func TestDialPlanNetworkWhitelist(t *testing.T) {
	spy := &resolveSpy{addrs: []string{"127.0.0.1"}}
	p := newTestPolicy(t, []string{"loopback"}, spy.resolve)
	plan := mustPlan(t, p, "h.example:80") // 此处解析 1 次
	for _, network := range []string{"unix", "unixgram", "ip:1", "bogus", ""} {
		if _, err := p.DialPlan(context.Background(), network, plan); !isDeny(err) {
			t.Errorf("DialPlan(%q) err = %v, want DenyError", network, err)
		}
	}
	// DialContext 对非法 network 在解析前直接拒绝
	if _, err := p.DialContext(context.Background(), "unix", "h.example:80"); !isDeny(err) {
		t.Errorf("DialContext(unix) err = %v, want DenyError", err)
	}
	if spy.calls != 1 {
		t.Errorf("resolve 调用 %d 次, want 1（非法 network 不触发解析）", spy.calls)
	}
}

func TestEscapeTarget(t *testing.T) {
	if got := EscapeTarget("a\nb"); got != `"a\nb"` {
		t.Errorf("EscapeTarget 换行未转义: got %s, want 带字面反斜杠的转义形态", got)
	}
	long := strings.Repeat("x", 300)
	if got := EscapeTarget(long); got != strconv.Quote(strings.Repeat("x", 256)) {
		t.Errorf("超长目标未按 256 字节截断: got 长度 %d", len(got))
	}
	if got := EscapeTarget("plain:80"); got != `"plain:80"` {
		t.Errorf("EscapeTarget 普通串 = %s, want %q 形态", got, "plain:80")
	}
}
