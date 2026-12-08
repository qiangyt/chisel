// security_review_log_test.go 钉住日志脱敏的两条端到端回归（设计 §6 4.8）：
//
//	R3: SOCKS CONNECT 带内嵌换行与 auth 密码的 FQDN 被策略拒绝——client 侧
//	    日志（deny Info 行 + tunnel Close Debug 行）既无密码、也无裸换行伪造行；
//	    线上回包仍恒为 ruleFailure。
//	R4: 计划成功但拨号失败（server 可控的 hostname 内嵌密码）——"Failed to
//	    dial" 行以 SafeTarget 的 hmac 形态渲染目标，密码不出现。
//
// 捕获方式：cio.SetDefaultOutput 换掉缺省日志目的地（原子读，不与并发
// logger 构造竞争；本用例后续创建的 client/server logger 及其全部 Fork
// 都落进同一 lockedBuffer），不做 os.Stderr 全局换血。server 行不在受害
// 日志范围内（如 R4 里 server 会回显 client 配置的 remote 串），断言只
// 针对 client 前缀的行。
package e2e_test

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	chclient "github.com/jpillora/chisel/client"
	chserver "github.com/jpillora/chisel/server"
	"github.com/jpillora/chisel/share/cio"
)

// captureDefault 把缺省日志目的地换成本用例的并发安全缓冲，返回读取函数
// 与恢复函数。
func captureDefault(t *testing.T) (out func() string, restore func()) {
	t.Helper()
	var logs lockedBuffer
	cio.SetDefaultOutput(&logs)
	return logs.String, func() { cio.SetDefaultOutput(os.Stderr) }
}

// assertClientLinesClean 断言每条 client 行都不含片段（server 行不在范围内）。
func assertClientLinesClean(t *testing.T, out string, fragments ...string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "client:") {
			continue
		}
		for _, f := range fragments {
			if strings.Contains(line, f) {
				t.Fatalf("client 日志行携带 %q: %q", f, line)
			}
		}
	}
}

// waitFor 轮询直到 out() 含 want 或超时。
func waitFor(t *testing.T, out func() string, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(out(), want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("等待日志片段 %q 超时，捕获=%q", want, out())
}

func TestSOCKSRejectLogNoCredential(t *testing.T) {
	const secret = "ssh-password-7f3c9d"
	out, restore := captureDefault(t)
	defer restore()
	bind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + bind + ":socks"},
			DialAllow: []string{"loopback"},
			Auth:      "e2e:" + secret, //client 侧注册脱敏凭证的前提
		},
	}
	_, _, teardown := tl.setup(t)
	target := "evil\nAUTH=" + secret
	c, rep := socksEntryRequestPoll(t, "127.0.0.1:"+bind, 0x01, target, 80)
	c.Close()
	if rep != 0x02 {
		teardown()
		t.Fatalf("REP = 0x%02x, want ruleFailure (wire 不变)", rep)
	}
	waitFor(t, out, "blocked by rules", 10*time.Second)
	teardown()
	logs := out()
	//密码（raw 或 %q 转义形态都含原文字面）与裸换行注入一律不得出现
	assertClientLinesClean(t, logs, secret)
	if strings.Contains(logs, "evil\n") {
		t.Fatalf("client 日志出现裸换行注入的伪造行: %q", logs)
	}
	if !strings.Contains(logs, "denied hmac=") {
		t.Fatalf("deny 行未用 SafeTarget 的 hmac 形态: %q", logs)
	}
	//tunnel Close 行应已按转义+脱敏形态渲染拒绝错误（单行）
	if !strings.Contains(logs, "Close") || !strings.Contains(logs, "blocked by rules") {
		t.Fatalf("client 日志缺少 tunnel Close 拒绝行: %q", logs)
	}
}

func TestDialFailureLogNoCredential(t *testing.T) {
	const secret = "ssh-password-7f3c9d"
	out, restore := captureDefault(t)
	defer restore()
	//先分配后关闭的端口：计划成功后拨号必然 connection refused
	cl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := cl.Addr().(*net.TCPAddr).Port
	_ = cl.Close()

	bind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + bind + ":" + secret + ".test:" + strconv.Itoa(closedPort)},
			DialAllow: []string{"127.0.0.1"},
			Auth:      "e2e:" + secret, //server 在 auth 期学到密码（脱敏注册的前提）
			//恶意 DNS：内嵌密码的 hostname 解析到放行地址 → 计划成功、拨号失败
			ResolveDialTargets: func(context.Context, string) ([]string, error) {
				return []string{"127.0.0.1"}, nil
			},
		},
	}
	_, _, teardown := tl.setup(t)

	//触发反向隧道：连 server 侧入口即可让 client 生成计划并拨号
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+bind, 5*time.Second)
	if err != nil {
		teardown()
		t.Fatalf("dial server entry: %v", err)
	}
	_, _ = conn.Write([]byte("x"))
	_ = conn.Close()

	waitFor(t, out, "Failed to dial", 10*time.Second)
	teardown()
	logs := out()
	//client 侧任何行都不得出现密码（脱敏层 + SafeTarget 双层兜住）
	assertClientLinesClean(t, logs, secret)
	//目标只以 hmac 形态出现在拨号失败行
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "Failed to dial") && !strings.Contains(line, "hmac=") {
			t.Fatalf("Failed-to-dial 行未用 SafeTarget 的 hmac 形态: %q", line)
		}
	}
}
