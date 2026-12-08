package dialpolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// fakeLogger 收集日志行，用于断言 New 的可观测性输出。
// 加锁：并发用例（socks_test.go 的 20 并发计划隔离）下同一策略的日志
// 会从多个 goroutine 同时写入。
type fakeLogger struct {
	mu     sync.Mutex
	infos  []string
	debugs []string
}

func (f *fakeLogger) Infof(format string, v ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.infos = append(f.infos, fmt.Sprintf(format, v...))
}
func (f *fakeLogger) Debugf(format string, v ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.debugs = append(f.debugs, fmt.Sprintf(format, v...))
}

// resolveSpy 统计 resolve 调用次数并固定返回结果，用于断言：
// 只有条目含 "server" 时才解析；解析失败/空结果/坏结果一律 fail-closed。
type resolveSpy struct {
	calls int
	addrs []string
	err   error
}

func (s *resolveSpy) resolve(_ context.Context, _ string) ([]string, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.addrs, nil
}

// enumerateFake 返回固定地址集合的枚举 fake，模拟接口枚举来源语义：
// 地址本身（不带前缀）、带 zone 的 link-local、v4-mapped 等形态由用例自选。
func enumerateFake(addrs ...netip.Addr) EnumerateFunc {
	return func() ([]netip.Addr, error) { return addrs, nil }
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("test bug: ParseAddr(%q): %v", s, err)
	}
	return a
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("test bug: ParsePrefix(%q): %v", s, err)
	}
	return p
}

// allowsVia 模拟运行期检查（与后续 dial.go 同构）：localNow 取自 policy 的 enumerate。
func allowsVia(t *testing.T, p *Policy, addr string, port int) bool {
	t.Helper()
	var localNow []netip.Addr
	if p.enumerate != nil {
		var err error
		localNow, err = p.enumerate()
		if err != nil {
			t.Fatalf("enumerate: %v", err)
		}
	}
	return p.allows(mustAddr(t, addr), port, localNow)
}

func checkAllow(t *testing.T, p *Policy, addr string, port int, want bool, desc string) {
	t.Helper()
	if got := allowsVia(t, p, addr, port); got != want {
		t.Errorf("allow(%s @ port %d) = %v, want %v", desc, port, got, want)
	}
}

func TestNewNotEnabled(t *testing.T) {
	for _, entries := range [][]string{nil, {}} {
		p, err := New(entries, "ignored.example.com", &fakeLogger{}, nil, nil)
		if p != nil || err != nil {
			t.Errorf("New(%v) = (%v, %v), want (nil, nil) 表示未启用", entries, p, err)
		}
	}
	var nilPolicy *Policy
	if nilPolicy.Enabled() {
		t.Errorf("nil policy Enabled() = true, want false（nil 安全）")
	}
}

func TestNewValid(t *testing.T) {
	cases := []struct {
		name       string
		entries    []string
		serverHost string
		check      func(t *testing.T, p *Policy)
	}{
		{
			name:    "loopback",
			entries: []string{"loopback"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].kind != kwLoopback {
					t.Errorf("entries[0].kind = %v, want kwLoopback", p.entries[0].kind)
				}
				checkAllow(t, p, "127.0.0.1", 1, true, "127.0.0.1（127/8 全端口）")
				checkAllow(t, p, "::1", 65535, true, "::1（全端口）")
				checkAllow(t, p, "::ffff:127.0.0.1", 80, true, "::ffff:127.0.0.1（unmap 后回环）")
				checkAllow(t, p, "10.0.0.5", 80, false, "10.0.0.5（非回环）")
			},
		},
		{
			name:    "local",
			entries: []string{"local"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].kind != kwLocal {
					t.Errorf("entries[0].kind = %v, want kwLocal", p.entries[0].kind)
				}
				checkAllow(t, p, "192.168.4.160", 80, true, "192.168.4.160（快照∩当前）")
				checkAllow(t, p, "192.168.4.161", 80, false, "192.168.4.161（同 /24 网段其他地址，绝不按前缀放行）")
				checkAllow(t, p, "127.0.0.1", 80, true, "127.0.0.1（loopback 部分显式并入，不依赖枚举）")
			},
		},
		{
			name:       "server",
			entries:    []string{"server"},
			serverHost: "127.0.0.1",
			check: func(t *testing.T, p *Policy) {
				if len(p.serverAddrs) != 1 || p.serverAddrs[0].Compare(mustAddr(t, "127.0.0.1")) != 0 {
					t.Errorf("serverAddrs = %v, want [127.0.0.1]", p.serverAddrs)
				}
				checkAllow(t, p, "127.0.0.1", 443, true, "127.0.0.1（server 展开）")
				checkAllow(t, p, "8.8.8.8", 443, false, "8.8.8.8（非 server）")
			},
		},
		{
			name:       "server-port-narrowed",
			entries:    []string{"server:443"},
			serverHost: "127.0.0.1",
			check: func(t *testing.T, p *Policy) {
				checkAllow(t, p, "127.0.0.1", 443, true, "127.0.0.1@443")
				checkAllow(t, p, "127.0.0.1", 8443, false, "127.0.0.1@8443（端口不匹配）")
			},
		},
		{
			name:       "local-port-narrowed",
			entries:    []string{"local:5173"},
			serverHost: "",
			check: func(t *testing.T, p *Policy) {
				checkAllow(t, p, "192.168.4.160", 5173, true, "192.168.4.160@5173")
				checkAllow(t, p, "192.168.4.160", 5174, false, "192.168.4.160@5174（端口不匹配）")
				checkAllow(t, p, "127.0.0.1", 5173, true, "127.0.0.1@5173（local 含 loopback 部分）")
			},
		},
		{
			name:    "cidr4",
			entries: []string{"10.0.0.0/24"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix.String() != "10.0.0.0/24" || p.entries[0].port != 0 {
					t.Errorf("entries[0] = %+v, want prefix 10.0.0.0/24 全端口", p.entries[0])
				}
				checkAllow(t, p, "10.0.0.1", 80, true, "10.0.0.1（网段内）")
				checkAllow(t, p, "10.0.1.1", 80, false, "10.0.1.1（网段外）")
			},
		},
		{
			name:    "cidr4-port",
			entries: []string{"10.0.0.0/24:5173"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix != mustPrefix(t, "10.0.0.0/24") || p.entries[0].port != 5173 {
					t.Errorf("entries[0] = %+v, want 10.0.0.0/24@5173", p.entries[0])
				}
				checkAllow(t, p, "10.0.0.1", 5173, true, "10.0.0.1@5173")
				checkAllow(t, p, "10.0.0.1", 5174, false, "10.0.0.1@5174（端口不匹配）")
			},
		},
		{
			name:    "cidr4-host-bits-masked",
			entries: []string{"10.0.0.5/24"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix.String() != "10.0.0.0/24" {
					t.Errorf("entries[0].prefix = %v, want 10.0.0.0/24（构造时 Masked）", p.entries[0].prefix)
				}
			},
		},
		{
			name:    "ip4-port",
			entries: []string{"127.0.0.1:5173"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix.String() != "127.0.0.1/32" || p.entries[0].port != 5173 {
					t.Errorf("entries[0] = %+v, want 127.0.0.1/32@5173", p.entries[0])
				}
				checkAllow(t, p, "127.0.0.1", 5173, true, "127.0.0.1@5173")
				checkAllow(t, p, "127.0.0.1", 5174, false, "127.0.0.1@5174（端口不匹配）")
				checkAllow(t, p, "127.0.0.2", 5173, false, "127.0.0.2@5173（地址不同）")
			},
		},
		{
			name:    "ip6-bare",
			entries: []string{"::1:5173"},
			check: func(t *testing.T, p *Policy) {
				// 裸 IPv6 = 完整地址条目，无端口（详见 TestIPv6BareIsNotPort）
				if p.entries[0].prefix.String() != "::1:5173/128" || p.entries[0].port != 0 {
					t.Errorf("entries[0] = %+v, want ::1:5173/128 全端口", p.entries[0])
				}
			},
		},
		{
			name:    "ip6-bracket-port",
			entries: []string{"[::1]:5173"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix.String() != "::1/128" || p.entries[0].port != 5173 {
					t.Errorf("entries[0] = %+v, want ::1/128@5173", p.entries[0])
				}
				checkAllow(t, p, "::1", 5173, true, "::1@5173")
				checkAllow(t, p, "::1", 5174, false, "::1@5174（端口不匹配）")
			},
		},
		{
			name:    "ip6-bracket-v4mapped-unmapped",
			entries: []string{"[::ffff:10.0.0.5]:80"},
			check: func(t *testing.T, p *Policy) {
				if p.entries[0].prefix.String() != "10.0.0.5/32" || p.entries[0].port != 80 {
					t.Errorf("entries[0] = %+v, want 10.0.0.5/32@80（条目地址 Unmap 存储）", p.entries[0])
				}
				checkAllow(t, p, "10.0.0.5", 80, true, "10.0.0.5@80")
				checkAllow(t, p, "10.0.0.5", 81, false, "10.0.0.5@81（端口不匹配）")
			},
		},
		{
			name:    "cidr6",
			entries: []string{"fe80::/10"},
			check: func(t *testing.T, p *Policy) {
				checkAllow(t, p, "fe80::1", 80, true, "fe80::1（fe80::/10 显式条目）")
				checkAllow(t, p, "2001:db8::1", 80, false, "2001:db8::1（网段外）")
			},
		},
		{
			name:    "mixed",
			entries: []string{"loopback", " 10.0.0.5 ", ""},
			check: func(t *testing.T, p *Policy) {
				if len(p.entries) != 2 {
					t.Fatalf("entries len = %d, want 2（空段跳过、其余 trim）", len(p.entries))
				}
				checkAllow(t, p, "10.0.0.5", 1, true, "10.0.0.5（trim 后命中）")
				checkAllow(t, p, "127.0.0.1", 9, true, "127.0.0.1（loopback）")
				checkAllow(t, p, "10.0.0.6", 9, false, "10.0.0.6")
			},
		},
		{
			name:    "dup",
			entries: []string{"loopback", "loopback"},
			check: func(t *testing.T, p *Policy) {
				if len(p.entries) != 2 {
					t.Errorf("entries len = %d, want 2（重复条目无害）", len(p.entries))
				}
				checkAllow(t, p, "127.0.0.1", 80, true, "127.0.0.1")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &resolveSpy{addrs: []string{"127.0.0.1"}}
			enum := enumerateFake(mustAddr(t, "192.168.4.160"))
			lg := &fakeLogger{}
			p, err := New(tc.entries, tc.serverHost, lg, spy.resolve, enum)
			if err != nil {
				t.Fatalf("New(%v, server=%q): unexpected error: %v", tc.entries, tc.serverHost, err)
			}
			if p == nil {
				t.Fatalf("New(%v) = nil policy, want enabled", tc.entries)
			}
			if !p.Enabled() {
				t.Fatalf("Enabled() = false, want true")
			}
			if len(lg.infos) == 0 {
				t.Errorf("启用时应有至少一条 Infof 日志，实际没有")
			}
			tc.check(t, p)
		})
	}
}

func TestNewInvalid(t *testing.T) {
	cases := []struct {
		name            string
		entries         []string
		wantErrContains string
	}{
		{"blank-only", []string{""}, ""},
		{"blank-spaces-only", []string{"  "}, ""},
		{"garbage", []string{"bad"}, `"bad"`},
		{"cidr-bad-bits", []string{"10.0.0.0/99"}, ""},
		{"port-out-of-range", []string{"10.0.0.0:99999"}, ""},
		{"port-zero", []string{"127.0.0.1:0"}, ""},
		{"port-service-name", []string{"127.0.0.1:http"}, ""},
		{"port-leading-plus", []string{"127.0.0.1:+80"}, ""},
		{"port-negative", []string{"127.0.0.1:-1"}, ""},
		{"v6-cidr-with-port", []string{"fe80::/10:80"}, ""},
		{"zone", []string{"fe80::1%eth0"}, `"fe80::1%eth0"`},
		{"zone-bracket", []string{"[fe80::1%eth0]:80"}, ""},
		{"unspecified-v4", []string{"0.0.0.0"}, ""},
		{"unspecified-v4-port", []string{"0.0.0.0:80"}, ""},
		{"unspecified-v6", []string{"::"}, ""},
		{"unspecified-bracket", []string{"[0.0.0.0]:80"}, ""},
		{"unspecified-mapped", []string{"::ffff:0.0.0.0"}, ""},
		{"unspecified-mapped-bracket", []string{"[::ffff:0.0.0.0]"}, ""},
		{"unspecified-mapped-port", []string{"[::ffff:0.0.0.0]:80"}, ""},
		{"bracket-trailing-garbage", []string{"[::1]:5173:9"}, ""},
		{"bracket-port-empty", []string{"[::1]:"}, ""},
		{"bracket-unclosed", []string{"[::1"}, ""},
		{"bare-v6-trailing-colon", []string{"::1:"}, ""},
		{"hostname-with-port", []string{"badname:80"}, ""},
		{"cidr-empty-port", []string{"10.0.0.0/24:"}, ""},
		{"keyword-port-zero", []string{"loopback:0"}, ""},
		{"keyword-port-service", []string{"local:http"}, ""},
		{"mixed-good-and-bad", []string{"loopback", "nonsense"}, `"nonsense"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &resolveSpy{addrs: []string{"1.2.3.4"}}
			p, err := New(tc.entries, "127.0.0.1", &fakeLogger{}, spy.resolve, enumerateFake())
			if err == nil {
				t.Errorf("New(%v) = nil error, want fail-closed error", tc.entries)
			}
			if p != nil {
				t.Errorf("New(%v) = non-nil policy, want nil on error", tc.entries)
			}
			if err != nil && tc.wantErrContains != "" && !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Errorf("error %q 不含具体条目 %q（要求报具体条目）", err, tc.wantErrContains)
			}
		})
	}
}

// TestIPv6BareIsNotPort 钉住设计 §5.4 的语法冲突裁定：
// 裸 IPv6 永远是完整地址条目（全端口），绝不产生「前缀地址 + 尾段端口」语义。
// ::1:5173:80 经实测是合法裸 IPv6（= 0:0:0:0:0:1:5173:80），2026-12-08 定案按设计接受。
func TestIPv6BareIsNotPort(t *testing.T) {
	lg := &fakeLogger{}
	t.Run("::1:5173", func(t *testing.T) {
		p, err := New([]string{"::1:5173"}, "", lg, nil, enumerateFake())
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		checkAllow(t, p, "::1:5173", 5173, true, "::1:5173@5173（地址匹配）")
		checkAllow(t, p, "::1:5173", 65535, true, "::1:5173@65535（全端口）")
		checkAllow(t, p, "::1", 5173, false, "::1@5173（地址不同，不得按 ::1+端口5173 解释）")
		checkAllow(t, p, "::5173", 5173, false, "::5173@5173（地址不同）")
	})
	t.Run("::1:5173:80", func(t *testing.T) {
		p, err := New([]string{"::1:5173:80"}, "", lg, nil, enumerateFake())
		if err != nil {
			t.Fatalf("New: %v（合法裸 IPv6 应接受）", err)
		}
		checkAllow(t, p, "::1:5173:80", 80, true, "::1:5173:80@80")
		checkAllow(t, p, "::1:5173:80", 443, true, "::1:5173:80@443（全端口）")
		checkAllow(t, p, "::1:5173", 80, false, "::1:5173@80（不得按 ::1:5173+端口80 解释）")
		checkAllow(t, p, "::1", 80, false, "::1@80（地址不同）")
	})
}

func TestServerKeywordResolve(t *testing.T) {
	t.Run("multi-result", func(t *testing.T) {
		spy := &resolveSpy{addrs: []string{"1.2.3.4", "5.6.7.8"}}
		p, err := New([]string{"server"}, "chisel.example.com", &fakeLogger{}, spy.resolve, enumerateFake())
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if spy.calls != 1 {
			t.Errorf("resolve 调用次数 = %d, want 1", spy.calls)
		}
		checkAllow(t, p, "1.2.3.4", 80, true, "1.2.3.4")
		checkAllow(t, p, "5.6.7.8", 80, true, "5.6.7.8")
		checkAllow(t, p, "6.6.7.8", 80, false, "6.6.7.8")
	})
	t.Run("resolve-error-fails-closed", func(t *testing.T) {
		spy := &resolveSpy{err: errors.New("dns boom")}
		if _, err := New([]string{"server"}, "chisel.example.com", &fakeLogger{}, spy.resolve, enumerateFake()); err == nil {
			t.Errorf("resolve 失败时 New = nil error, want error（fail-closed）")
		}
	})
	t.Run("empty-result-fails-closed", func(t *testing.T) {
		spy := &resolveSpy{addrs: nil}
		if _, err := New([]string{"server"}, "h", &fakeLogger{}, spy.resolve, enumerateFake()); err == nil {
			t.Errorf("解析结果为空时 New = nil error, want error")
		}
	})
	t.Run("bad-result-fails-closed", func(t *testing.T) {
		spy := &resolveSpy{addrs: []string{"not-an-ip"}}
		if _, err := New([]string{"server"}, "h", &fakeLogger{}, spy.resolve, enumerateFake()); err == nil {
			t.Errorf("解析结果非 IP 时 New = nil error, want error")
		}
	})
	t.Run("zoned-result-fails-closed", func(t *testing.T) {
		spy := &resolveSpy{addrs: []string{"fe80::1%eth0"}}
		if _, err := New([]string{"server"}, "h", &fakeLogger{}, spy.resolve, enumerateFake()); err == nil {
			t.Errorf("解析结果带 zone 时 New = nil error, want error")
		}
	})
	t.Run("unspecified-result-fails-closed", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0"} {
			spy := &resolveSpy{addrs: []string{addr}}
			if _, err := New([]string{"server"}, "h", &fakeLogger{}, spy.resolve, enumerateFake()); err == nil {
				t.Errorf("解析结果为未指定地址 %q 时 New = nil error, want error", addr)
			}
		}
	})
	t.Run("default-resolver-ip-literal", func(t *testing.T) {
		// resolve 为 nil 时用 net.DefaultResolver.LookupHost；IP 字面量解析不依赖网络
		p, err := New([]string{"server"}, "127.0.0.1", &fakeLogger{}, nil, enumerateFake())
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		checkAllow(t, p, "127.0.0.1", 80, true, "127.0.0.1")
	})
	t.Run("empty-host-fails-closed", func(t *testing.T) {
		if _, err := New([]string{"server"}, "", &fakeLogger{}, nil, enumerateFake()); err == nil {
			t.Errorf(`条目含 "server" 而 server host 为空时 New = nil error, want error`)
		}
	})
	t.Run("resolve-not-called-without-server-entry", func(t *testing.T) {
		spy := &resolveSpy{addrs: []string{"1.2.3.4"}}
		if _, err := New([]string{"loopback"}, "h", &fakeLogger{}, spy.resolve, enumerateFake()); err != nil {
			t.Fatalf("New: %v", err)
		}
		if spy.calls != 0 {
			t.Errorf("resolve 调用次数 = %d, want 0（无 server 条目不应解析）", spy.calls)
		}
	})
}

func TestLocalEnumeration(t *testing.T) {
	// fake 模拟接口枚举的三种来源形态：
	// 192.168.4.160 —— 地址本身（fake 模拟 "/24 来源、仅取地址"）；
	// fe80::1%eth0 —— link-local + zone（枚举层应排除）；
	// ::ffff:10.0.0.9 —— v4-mapped（枚举层应 unmap）。
	current := []netip.Addr{
		mustAddr(t, "192.168.4.160"),
		mustAddr(t, "fe80::1%eth0"),
		mustAddr(t, "::ffff:10.0.0.9"),
	}
	enum := func() ([]netip.Addr, error) { return append([]netip.Addr(nil), current...), nil }
	lg := &fakeLogger{}
	p, err := New([]string{"local"}, "", lg, nil, enum)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(p.localSnapshot) != 2 {
		t.Errorf("localSnapshot = %v, want 2 个地址（link-local 排除后只剩 .160 与 10.0.0.9）", p.localSnapshot)
	}
	checkAllow(t, p, "10.0.0.9", 80, true, "10.0.0.9（::ffff: unmap 后命中）")
	checkAllow(t, p, "192.168.4.160", 80, true, "192.168.4.160")
	checkAllow(t, p, "192.168.4.161", 80, false, "192.168.4.161（同 /24 网段其他地址，绝不按前缀放行）")
	checkAllow(t, p, "fe80::1", 80, false, "fe80::1（link-local 排除）")

	t.Run("snapshot-intersect-current", func(t *testing.T) {
		// 快照是最大允许集合，生效集合 = 快照 ∩ 当前枚举（只减不增）
		current = []netip.Addr{mustAddr(t, "192.168.4.160")} // 10.0.0.9 已失效
		checkAllow(t, p, "10.0.0.9", 80, false, "10.0.0.9（在快照、不在当前 → 失去授权）")
		checkAllow(t, p, "192.168.4.160", 80, true, "192.168.4.160（快照∩当前仍在）")
		current = []netip.Addr{
			mustAddr(t, "192.168.4.160"),
			mustAddr(t, "10.0.0.9"),
			mustAddr(t, "10.0.0.77"), // 运行中新出现
		}
		checkAllow(t, p, "10.0.0.77", 80, false, "10.0.0.77（在当前、不在快照 → 不自动放行）")
		checkAllow(t, p, "10.0.0.9", 80, true, "10.0.0.9（重新出现且在快照内 → 恢复）")
		checkAllow(t, p, "127.0.0.1", 80, true, "127.0.0.1（loopback 部分不受复核影响）")
	})
	t.Run("runtime-enumerate-failure-tightens", func(t *testing.T) {
		// 运行期枚举失败按空处理 = 只收紧：local 地址失去授权，loopback 保留。
		// 该兜底属于调用方（后续 dial.go 生成拨号计划处）；allows 收到 nil localNow 即此形态。
		if p.allows(mustAddr(t, "192.168.4.160"), 80, nil) {
			t.Errorf("localNow 为空时 192.168.4.160 仍被放行, want false")
		}
		if !p.allows(mustAddr(t, "127.0.0.1"), 80, nil) {
			t.Errorf("localNow 为空时 127.0.0.1 被拒, want true（loopback 不受复核影响）")
		}
	})
	t.Run("enumerate-error-at-startup-fails-closed", func(t *testing.T) {
		boom := func() ([]netip.Addr, error) { return nil, errors.New("iface boom") }
		if _, err := New([]string{"local"}, "", &fakeLogger{}, nil, boom); err == nil {
			t.Errorf("启动枚举失败时 New = nil error, want error（fail-closed）")
		}
	})
	t.Run("default-enumerate-when-nil", func(t *testing.T) {
		p2, err := New([]string{"local"}, "", &fakeLogger{}, nil, nil)
		if err != nil {
			t.Fatalf("默认枚举 New: %v", err)
		}
		if !p2.Enabled() {
			t.Fatalf("Enabled() = false, want true")
		}
		// 只断言 loopback 显式并入；不断言具体机器地址，保持测试环境无关
		checkAllow(t, p2, "127.0.0.1", 80, true, "127.0.0.1")
	})
}

func TestFilterLocalRejectsMappedUnspecified(t *testing.T) {
	got := filterLocal([]netip.Addr{
		mustAddr(t, "::ffff:0.0.0.0"),
		mustAddr(t, "192.0.2.10"),
	})
	if len(got) != 1 || got[0].Compare(mustAddr(t, "192.0.2.10")) != 0 {
		t.Fatalf("filterLocal = %v, want only [192.0.2.10]; mapped unspecified must be discarded after Unmap", got)
	}
}

func TestParseEntryKeywords(t *testing.T) {
	// 关键字整词匹配：形近字符串不得命中（localX 不能当 local）
	for _, bad := range []string{"localhost", "localX", "locals", "loopbackx", "server2", "Loopback"} {
		if _, err := parseEntry(bad); err == nil {
			t.Errorf("parseEntry(%q) = nil error, want error（关键字整词匹配）", bad)
		}
	}
	cases := []struct {
		in   string
		kind entryKind
		port int
	}{
		{"loopback", kwLoopback, 0},
		{"local", kwLocal, 0},
		{"server", kwServer, 0},
		{"loopback:80", kwLoopback, 80},
		{"local:5173", kwLocal, 5173},
		{"server:443", kwServer, 443},
	}
	for _, tc := range cases {
		e, err := parseEntry(tc.in)
		if err != nil {
			t.Errorf("parseEntry(%q): %v", tc.in, err)
			continue
		}
		if e.kind != tc.kind || e.port != tc.port {
			t.Errorf("parseEntry(%q) = {kind:%v port:%d}, want {kind:%v port:%d}", tc.in, e.kind, e.port, tc.kind, tc.port)
		}
	}
	// 裸 v4 = 地址条目全端口
	e, err := parseEntry("10.0.0.5")
	if err != nil {
		t.Fatalf("parseEntry(10.0.0.5): %v", err)
	}
	if e.kind != kwPrefix || e.prefix.String() != "10.0.0.5/32" || e.port != 0 {
		t.Errorf("parseEntry(10.0.0.5) = %+v, want 10.0.0.5/32 全端口", e)
	}
}

func TestParsePort(t *testing.T) {
	for s, want := range map[string]int{"1": 1, "80": 80, "65535": 65535, "080": 80} {
		got, err := parsePort(s)
		if err != nil || got != want {
			t.Errorf("parsePort(%q) = (%d, %v), want (%d, nil)", s, got, err, want)
		}
	}
	for _, s := range []string{"", "0", "00", "65536", "99999", "+80", "-1", "http", " 80", "80 "} {
		if got, err := parsePort(s); err == nil {
			t.Errorf("parsePort(%q) = (%d, nil), want error（端口必须 1-65535 十进制）", s, got)
		}
	}
}
