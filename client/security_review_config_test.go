package chclient

// security_review_config_test.go 钉住 R2 的回归：恶意 server 在密码认证阶段
// 学到客户端密码后，把它反射进 config 拒绝回包的任意 payload——客户端日志
// 必须只出现固定文案 "server rejected client config"，payload 与密码永不进
// 日志，也不能借 payload 内嵌换行伪造日志行（设计 §6 4.8）。

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	chshare "github.com/jpillora/chisel/share"
	"github.com/jpillora/chisel/share/cnet"
	"golang.org/x/crypto/ssh"
)

func TestConfigRejectPayloadNeverLogged(t *testing.T) {
	const secret = "ssh-password-7f3c9d"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	//minimal malicious SSH-over-websocket server: accepts any password
	//(learning it), then reflects it back via the config reject payload
	sshConfig := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	sshConfig.AddHostKey(signer)
	upgrader := websocket.Upgrader{
		Subprotocols: []string{chshare.ProtocolVersion},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn, _, reqs, err := ssh.NewServerConn(cnet.NewWebSocketConn(ws), sshConfig)
		if err != nil {
			return
		}
		defer conn.Close()
		for req := range reqs {
			if req.Type == "config" {
				req.Reply(false, []byte("rejected\nAUTH="+secret))
				return
			}
			req.Reply(false, nil)
		}
	}))
	defer ts.Close()

	var logs bytes.Buffer
	c, err := NewClient(&Config{
		Server:           ts.URL,
		Remotes:          []string{"R:1080:socks"},
		DialAllow:        []string{"loopback"},
		Auth:             "review:" + secret,
		MaxRetryCount:    0,
		MinRetryInterval: time.Millisecond,
		MaxRetryInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Logger.SetOutput(&logs)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = c.Wait()
	out := logs.String()
	//拒绝本身必须可见（可排查），但只许固定文案
	if !strings.Contains(out, "server rejected client config") {
		t.Fatalf("日志缺少固定拒绝文案: %q", out)
	}
	//payload 与密码永不进日志（raw 与 %q 转义形态都含原文字面）
	if strings.Contains(out, secret) {
		t.Fatalf("日志泄露 auth 密码: %q", out)
	}
	//无伪造日志行：payload 的 "AUTH=<密码>" 不得以任何行出现
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "AUTH=") {
			t.Fatalf("恶意 payload 伪造了日志行: %q", line)
		}
	}
}
