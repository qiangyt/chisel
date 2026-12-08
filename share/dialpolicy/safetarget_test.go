package dialpolicy

// safetarget_test.go 钉住 SafeTarget 的日志安全渲染契约（设计 §6 4.8）：
// IP 字面量原样、hostname 只留 hmac 短摘要、畸形目标整串 %q 转义；
// 以及 deny 日志（R1）不再携带 server 可控的原始目标串。

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/jpillora/chisel/share/cio"
)

func TestSafeTargetIPLiteral(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8080":        "127.0.0.1:8080",
		"[::1]:80":              "[::1]:80",
		"[::ffff:127.0.0.1]:80": "127.0.0.1:80", //v4-mapped 统一 Unmap 规范化
		"192.0.2.5:1":           "192.0.2.5:1",
		"[2001:db8::9]:65535":   "[2001:db8::9]:65535",
	}
	for in, want := range cases {
		if got := SafeTarget(in); got != want {
			t.Errorf("SafeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeTargetHostnameHMAC(t *testing.T) {
	shape := regexp.MustCompile(`^hmac=[0-9a-f]{8}:80$`)
	got := SafeTarget("example.com:80")
	if !shape.MatchString(got) {
		t.Fatalf("SafeTarget(%q) = %q, want hmac=<8位小写hex>:80 形态", "example.com:80", got)
	}
	if strings.Contains(got, "example") {
		t.Fatalf("hostname 原文片段泄漏进渲染结果: %q", got)
	}
	if again := SafeTarget("example.com:80"); again != got {
		t.Fatalf("渲染不确定: %q vs %q", got, again)
	}
	if other := SafeTarget("other.example:80"); other == got {
		t.Fatalf("不同 hostname 得到相同摘要: %q", other)
	}
}

func TestSafeTargetMalformed(t *testing.T) {
	cases := []string{"no-port", "host:99999", "host:0", "host:name", ":80"}
	for _, in := range cases {
		want := EscapeTarget(in)
		if got := SafeTarget(in); got != want {
			t.Errorf("SafeTarget(%q) = %q, want 全转义形态 %q", in, got, want)
		}
	}
}

// TestDenyLogNoSecret 是 R1 的永久回归：server 把 auth 期学到的密码嵌入目标串
// （"<密码>:80"），解析失败走到缺省 Info deny 日志——日志里只许出现 hmac 形态。
func TestDenyLogNoSecret(t *testing.T) {
	const secret = "ssh-password-7f3c9d"
	var buf bytes.Buffer
	cl := cio.NewLogger("client")
	cl.Info = true //缺省 Info 级别（deny 日志的可见级别）
	cl.SetOutput(&buf)
	cl.SetRedact(secret) //双保险层：即便有目标串漏进日志也会被替换
	p, err := New([]string{"loopback"}, "", cl, errResolver(errors.New("stop")), enumerateFake())
	if err != nil {
		t.Fatal(err)
	}
	_, derr := p.Plan(context.Background(), secret+":80")
	if !isDeny(derr) {
		t.Fatalf("Plan(%q) err = %v, want DenyError", secret+":80", derr)
	}
	out := buf.String()
	if !strings.Contains(out, "denied") {
		t.Fatalf("没有 deny 日志: %q", out)
	}
	if !strings.Contains(out, "hmac=") {
		t.Fatalf("deny 日志未用 SafeTarget 的 hmac 形态: %q", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("deny 日志携带 server 反射的凭证: %q", out)
	}
	//每条日志恒为单行（行尾换行除外），无伪造行
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if !strings.Contains(line, "[dial-policy]") {
			t.Fatalf("出现伪造日志行: %q", line)
		}
	}
}
