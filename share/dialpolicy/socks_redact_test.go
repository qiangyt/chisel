// socks_redact_test.go 钉住 R3 的回归：SOCKS CONNECT 带内嵌换行与凭证的 FQDN
// 被规则拒绝时——
//  1. 线上回包恒为 ruleFailure（0x02），wire 不变；
//  2. 策略自身的 Info deny 日志经 SafeTarget 渲染，不含 FQDN 原文/凭证/裸换行；
//  3. ServeConn 返回的 go-socks5 错误文本（tunnel 会以 Close Debug 日志输出它）
//     经 EscapeTarget 转义 + cio 脱敏层渲染后同样安全——这里按 tunnel 的渲染
//     方式镜像验证这两层叠加的净化效果。
package dialpolicy

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/jpillora/chisel/share/cio"
)

func socksDenyExchange(t *testing.T, p *Policy, target string, port int) (byte, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- p.NewSOCKSServer(context.Background()).ServeConn(server) }()
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(client, greeting); err != nil {
		t.Fatal(err)
	}
	req := []byte{5, 1, 0, 3, byte(len(target))}
	req = append(req, target...)
	req = append(req, 0, byte(port))
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	return reply[1], <-errCh
}

func TestSOCKSDenyLogNoCredential(t *testing.T) {
	const secret = "ssh-password-7f3c9d"
	var buf bytes.Buffer
	cl := cio.NewLogger("client")
	cl.Info = true
	cl.Debug = true
	cl.SetOutput(&buf)
	cl.SetRedact(secret)
	p, err := New([]string{"192.0.2.1"}, "", cl, planResolver("192.0.2.2"), enumerateFake())
	if err != nil {
		t.Fatal(err)
	}
	rep, serveErr := socksDenyExchange(t, p, "evil\n"+secret, 80)
	if rep != 0x02 {
		t.Fatalf("SOCKS REP = 0x%02x, want 0x02 (ruleFailure, wire 不变)", rep)
	}
	if serveErr == nil {
		t.Fatal("拒绝的 SOCKS 请求返回 nil error")
	}
	out := buf.String()
	for _, leak := range []string{secret, "evil\n", "evil\\n"} {
		if strings.Contains(out, leak) {
			t.Fatalf("deny 日志携带 server 可控目标串片段 %q: %q", leak, out)
		}
	}
	//策略自身日志无伪造行：每行都来自 dial-policy 出口
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if !strings.Contains(line, "[dial-policy]") {
			t.Fatalf("出现伪造日志行: %q", line)
		}
	}
	if !strings.Contains(out, "denied hmac=") {
		t.Fatalf("deny 行未用 SafeTarget 的 hmac 形态: %q", out)
	}
	//镜像 tunnel Close 行的渲染（EscapeTarget 转义 + cio 脱敏两层叠加）：
	//错误文本内嵌的换行与凭证同样不得穿透
	cl.Debugf("Close (error %s)", EscapeTarget(serveErr.Error()))
	full := buf.String()
	if strings.Contains(full, secret) {
		t.Fatalf("错误文本经转义+脱敏渲染后仍泄露凭证: %q", full)
	}
	if !strings.Contains(full, `Connect to evil\n[redacted] (<nil>):80 blocked by rules`) {
		t.Fatalf("Close 行未按转义+脱敏形态渲染: %q", full)
	}
}
