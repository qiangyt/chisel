package dialpolicy

// socks_test.go 钉住 SOCKS 接入的行为：FQDN 单次解析 + 多候选重试、拒绝路径
// 零接触、BIND/ASSOCIATE 一律 ruleFailure、IP 字面量现构计划、并发下各请求
// 计划互不串扰（race 下跑）。客户端用手写最小 SOCKS5 字节流（不引第三方包），
// 服务端直接 Server.ServeConn 于 net.Pipe。

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// servePolicySOCKS 起一个策略 SOCKS 服务端于 net.Pipe，返回客户端侧连接
// (已设 10s deadline 防测试悬挂)。channelCtx 模拟 tunnel 传入的 channel ctx。
func servePolicySOCKS(t *testing.T, p *Policy, channelCtx context.Context) net.Conn {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.NewSOCKSServer(channelCtx).ServeConn(serverConn)
	}()
	t.Cleanup(func() {
		clientConn.Close()
		<-done // ServeConn 在连接关闭后返回，确保 goroutine 不悬挂
	})
	if err := clientConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	return clientConn
}

// socksGreet 发送无认证 greeting（0x05 0x01 0x00），断言服务端选 no-auth。
func socksGreet(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("greeting reply = %v, want [5 0]（no-auth）", rep)
	}
}

// socksRequestBytes 构造 SOCKS5 请求字节：IP 字面量按 ATYP 0x01/0x04 编码，
// 其余按 FQDN（ATYP 0x03，长度前缀）。
func socksRequestBytes(cmd byte, target string, port int) []byte {
	b := []byte{0x05, cmd, 0x00}
	if a, err := netip.ParseAddr(target); err == nil {
		//v4-mapped 形态（如 ::ffff:127.0.0.1）Is4 为假 → 按 ATYP 0x04 的
		//16 字节编码发出，恰好覆盖"ATYP=0x04 携带 mapped 字节"的用例
		if a.Is4() {
			b = append(b, 0x01)
			b4 := a.As4()
			b = append(b, b4[:]...)
		} else {
			b = append(b, 0x04)
			b16 := a.As16()
			b = append(b, b16[:]...)
		}
	} else {
		b = append(b, 0x03, byte(len(target)))
		b = append(b, target...)
	}
	return append(b, byte(port>>8), byte(port&0xff))
}

// socksRequest 发送请求并读完整回复，返回 REP 码（0x00 成功 / 0x02 ruleFailure /
// 0x07 commandNotSupported 等）。
func socksRequest(t *testing.T, c net.Conn, cmd byte, target string, port int) byte {
	t.Helper()
	if _, err := c.Write(socksRequestBytes(cmd, target, port)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return socksReplyCode(t, c)
}

// socksReplyCode 读取完整 SOCKS5 回复（头 4 字节 + 按 ATYP 的地址 + 端口），返回 REP 码。
func socksReplyCode(t *testing.T, c net.Conn) byte {
	t.Helper()
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("read reply head: %v", err)
	}
	if head[0] != 0x05 {
		t.Fatalf("reply version = %d, want 5", head[0])
	}
	switch head[3] {
	case 0x01:
		io.ReadFull(c, make([]byte, 4+2))
	case 0x04:
		io.ReadFull(c, make([]byte, 16+2))
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		io.ReadFull(c, make([]byte, int(l[0])+2))
	default:
		t.Fatalf("reply addr type = %d, want 1/3/4", head[3])
	}
	return head[1]
}

// socksEcho 往已建立的代理通道写 payload 并断言原样回读（数据确实穿过隧道）。
func socksEcho(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
}

// freePortOn 分配一个曾在 host 上监听、现已关闭的端口（该 host:port 无监听）。
func freePortOn(t *testing.T, host string) int {
	t.Helper()
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestSOCKSFQDNSingleResolveAndRetry(t *testing.T) {
	//第一允许 IP（127.0.0.1）无监听：先占端口再关掉，并在同端口布防
	//不允许的 127.0.0.3——若实现错误回退到计划外地址，deniedCnt 必 >0
	port := freePortOn(t, "127.0.0.1")
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
		c.Close()
		t.Fatalf("127.0.0.1:%d 竟可连, 测试前提失效", port)
	}
	_, deniedCnt := echoTCP(t, fmt.Sprintf("127.0.0.3:%d", port))
	_, allowedCnt := echoTCP(t, fmt.Sprintf("127.0.0.2:%d", port))

	spy := &resolveSpy{addrs: []string{"127.0.0.1", "127.0.0.3", "127.0.0.2"}}
	p := newTestPolicy(t, []string{"127.0.0.1", "127.0.0.2"}, spy.resolve)
	c := servePolicySOCKS(t, p, context.Background())
	socksGreet(t, c)
	target := fmt.Sprintf("retry.example:%d", port)
	if rep := socksRequest(t, c, 0x01, "retry.example", port); rep != 0x00 {
		t.Fatalf("CONNECT %s REP = 0x%02x, want 0x00（第一允许 IP 失败应继续第二允许 IP）", target, rep)
	}
	socksEcho(t, c, "socks-retry-ok")
	if got := allowedCnt.Load(); got == 0 {
		t.Errorf("允许候选 127.0.0.2 未被服务端 Accept")
	}
	if got := deniedCnt.Load(); got != 0 {
		t.Errorf("计划外地址 127.0.0.3 被接触, Accept=%d（失败绝不回退到不允许地址）", got)
	}
	if spy.calls != 1 {
		t.Errorf("resolve 调用 %d 次, want 1（整个请求只解析一次，无第二次 DNS）", spy.calls)
	}
}

func TestSOCKSDenyAllRuleFailure(t *testing.T) {
	l, cnt := echoTCP(t, "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	//白名单不含候选：全拒绝 → ruleFailure，且目标零接触
	p := newTestPolicy(t, []string{"10.0.0.0/8"}, planResolver("127.0.0.1"))
	c := servePolicySOCKS(t, p, context.Background())
	socksGreet(t, c)
	if rep := socksRequest(t, c, 0x01, "evil.example", port); rep != 0x02 {
		t.Fatalf("全拒绝 CONNECT REP = 0x%02x, want 0x02（ruleFailure）", rep)
	}
	time.Sleep(50 * time.Millisecond) // 给可能存在的错误连接路径留窗口
	if got := cnt.Load(); got != 0 {
		t.Errorf("拒绝路径接触了目标服务, Accept=%d, want 0（目标零字节零连接）", got)
	}
}

func TestSOCKSBindAssociateRuleFailure(t *testing.T) {
	p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))
	for _, tc := range []struct {
		cmd  byte
		name string
	}{{0x02, "BIND"}, {0x03, "ASSOCIATE"}} {
		c := servePolicySOCKS(t, p, context.Background())
		socksGreet(t, c)
		if rep := socksRequest(t, c, tc.cmd, "bind.example", 80); rep != 0x02 {
			t.Errorf("%s REP = 0x%02x, want 0x02（策略下 ruleFailure，不进实现层）", tc.name, rep)
		}
	}
}

func TestSOCKSIPLiteralPlan(t *testing.T) {
	l, cnt := echoTCP(t, "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	denyL, denyCnt := echoTCP(t, "127.0.0.2:0")
	denyPort := denyL.Addr().(*net.TCPAddr).Port

	t.Run("allowed-v4-literal", func(t *testing.T) {
		p := newTestPolicy(t, []string{"127.0.0.1"}, nil) //字面量不应触发解析
		c := servePolicySOCKS(t, p, context.Background())
		socksGreet(t, c)
		if rep := socksRequest(t, c, 0x01, "127.0.0.1", port); rep != 0x00 {
			t.Fatalf("allowed literal CONNECT REP = 0x%02x, want 0x00", rep)
		}
		socksEcho(t, c, "literal-ok")
	})

	t.Run("denied-literal-rule-failure", func(t *testing.T) {
		p := newTestPolicy(t, []string{"127.0.0.1"}, nil)
		c := servePolicySOCKS(t, p, context.Background())
		socksGreet(t, c)
		if rep := socksRequest(t, c, 0x01, "127.0.0.2", denyPort); rep != 0x02 {
			t.Fatalf("denied literal CONNECT REP = 0x%02x, want 0x02", rep)
		}
		if got := denyCnt.Load(); got != 0 {
			t.Errorf("拒绝的字面量目标被接触, Accept=%d, want 0", got)
		}
	})

	t.Run("mapped-v6-literal-matches-v4-rule", func(t *testing.T) {
		//ATYP=0x04 携带 v4-mapped 字节 → Unmap 后应命中 127.0.0.1 条目
		p := newTestPolicy(t, []string{"127.0.0.1"}, nil)
		c := servePolicySOCKS(t, p, context.Background())
		socksGreet(t, c)
		if rep := socksRequest(t, c, 0x01, "::ffff:127.0.0.1", port); rep != 0x00 {
			t.Fatalf("mapped literal CONNECT REP = 0x%02x, want 0x00（::ffff:127.0.0.1 Unmap 后命中）", rep)
		}
		socksEcho(t, c, "mapped-ok")
	})

	t.Run("unspecified-literal-denied", func(t *testing.T) {
		p := newTestPolicy(t, []string{"loopback"}, nil)
		c := servePolicySOCKS(t, p, context.Background())
		socksGreet(t, c)
		if rep := socksRequest(t, c, 0x01, "0.0.0.0", port); rep != 0x02 {
			t.Fatalf("0.0.0.0 CONNECT REP = 0x%02x, want 0x02（未指定地址拒绝）", rep)
		}
	})

	if got := cnt.Load(); got < 1 {
		t.Errorf("允许目标未被服务端 Accept")
	}
}

func TestSOCKSMappedUnspecifiedZeroContact(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  string
		resolve ResolveFunc
	}{
		{name: "literal", target: "::ffff:0.0.0.0"},
		{name: "resolved", target: "mapped.example", resolve: planResolver("::ffff:0.0.0.0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, accepts := echoTCP(t, "127.0.0.1:0")
			port := l.Addr().(*net.TCPAddr).Port
			p := newTestPolicy(t, []string{"0.0.0.0/0"}, tc.resolve)
			c := servePolicySOCKS(t, p, context.Background())
			socksGreet(t, c)
			if rep := socksRequest(t, c, 0x01, tc.target, port); rep != 0x02 {
				t.Errorf("mapped unspecified CONNECT REP = 0x%02x, want 0x02", rep)
			}
			time.Sleep(50 * time.Millisecond)
			if got := accepts.Load(); got != 0 {
				t.Errorf("mapped unspecified SOCKS target accepted %d connections, want zero target contact", got)
			}
		})
	}
}

func TestSOCKSDialPlannedGuards(t *testing.T) {
	//Dial 钩子的两道防线：请求 ctx 无计划、拨号端口与计划不符——
	//正常链路不会触发（计划与请求同源），防线被破坏时必须 fail-closed。
	//直接调未导出的 dialPlanned 并手工装 ctx（与 Rules 返回值同构）。
	l, _ := echoTCP(t, "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	p := newTestPolicy(t, []string{"loopback"}, planResolver("127.0.0.1"))

	t.Run("no-plan-in-ctx-denied", func(t *testing.T) {
		if _, err := p.dialPlanned(context.Background(), "tcp", "127.0.0.1:80"); !isDeny(err) {
			t.Errorf("ctx 无计划 err = %v, want DenyError", err)
		}
	})
	t.Run("port-mismatch-denied", func(t *testing.T) {
		plan := mustPlan(t, p, fmt.Sprintf("h.example:%d", port))
		ctx := context.WithValue(context.Background(), planCtxKey{}, plan)
		if _, err := p.dialPlanned(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port+1)); !isDeny(err) {
			t.Errorf("端口不符 err = %v, want DenyError", err)
		}
	})
	t.Run("matching-port-dials", func(t *testing.T) {
		plan := mustPlan(t, p, fmt.Sprintf("h.example:%d", port))
		ctx := context.WithValue(context.Background(), planCtxKey{}, plan)
		conn, err := p.dialPlanned(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatalf("同端口拨号: %v", err)
		}
		conn.Close()
	})
}

func TestSOCKSConcurrentPlanIsolation(t *testing.T) {
	//20 个异名 fake 主机各自解析到不同的 127.0.0.i，各自 echo 服务：
	//并发下每个请求的计划必须只含自己的地址、数据不串（race 检测器下跑）
	const n = 20
	ports := make([]int, n+1)
	counts := make([]*atomic.Int32, n+1)
	for i := 1; i <= n; i++ {
		l, cnt := echoTCP(t, fmt.Sprintf("127.0.0.%d:0", i))
		ports[i] = l.Addr().(*net.TCPAddr).Port
		counts[i] = cnt
	}
	resolver := func(_ context.Context, host string) ([]string, error) {
		var i int
		if _, err := fmt.Sscanf(host, "h%d.example", &i); err != nil || i < 1 || i > n {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		return []string{fmt.Sprintf("127.0.0.%d", i)}, nil
	}
	p := newTestPolicy(t, []string{"loopback"}, ResolveFunc(resolver))

	errs := make(chan error, n)
	for i := 1; i <= n; i++ {
		i := i
		go func() {
			payload := fmt.Sprintf("payload-%d", i)
			c := servePolicySOCKS(t, p, context.Background())
			socksGreet(t, c)
			if rep := socksRequest(t, c, 0x01, fmt.Sprintf("h%d.example", i), ports[i]); rep != 0x00 {
				errs <- fmt.Errorf("h%d: REP = 0x%02x, want 0x00", i, rep)
				return
			}
			//数据必须回到自己的 echo：串单会收到别的 payload 或对端 EOF
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write([]byte(payload)); err != nil {
				errs <- fmt.Errorf("h%d: write: %v", i, err)
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil {
				errs <- fmt.Errorf("h%d: read echo: %v", i, err)
				return
			}
			if string(got) != payload {
				errs <- fmt.Errorf("h%d: echo = %q, want %q（计划串单）", i, got, payload)
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	for i := 1; i <= n; i++ {
		if got := counts[i].Load(); got == 0 {
			t.Errorf("h%d 的 echo 服务未被接触", i)
		}
	}
}
