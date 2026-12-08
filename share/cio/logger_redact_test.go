package cio

// logger_redact_test.go 钉住日志脱敏层（设计 §6 4.8）：注册的凭证永不进日志、
// server 可控文本无法借裸换行伪造日志行、Fork 继承脱敏注册、未注册时保持
// 上游原行为（原样输出，含裸换行）。

import (
	"bytes"
	"strings"
	"testing"
)

const redactTestSecret = "ssh-password-7f3c9d"

func TestSetRedactReplacesSecret(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger("client")
	l.Info = true
	l.SetOutput(&buf)
	l.SetRedact(redactTestSecret)
	l.Infof("denied target %s", redactTestSecret+":80")
	l.Debugf("debug leak %s", redactTestSecret) //Debug 未开启，不应出现
	out := buf.String()
	if strings.Contains(out, redactTestSecret) {
		t.Fatalf("日志泄露已注册凭证: %q", out)
	}
	if !strings.Contains(out, "denied target [redacted]:80") {
		t.Fatalf("凭证未替换为 [redacted]: %q", out)
	}
	if strings.Contains(out, "debug leak") {
		t.Fatalf("Debug 未开启却有输出: %q", out)
	}
}

func TestSetRedactNeutralizesNewlines(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger("client")
	l.SetOutput(&buf)
	l.SetRedact(redactTestSecret) //注册任意凭证即启用整层净化
	l.Info = true
	l.Debug = true
	l.Debugf("close (error %s)", "Connect to evil\n"+redactTestSecret+"\r(<nil>):80 blocked")
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("消息内裸换行未被中和（应只有行尾一个换行）: %q", out)
	}
	if !strings.Contains(out, `evil\n`+`[redacted]\r`) {
		t.Fatalf("换行/回车未被替换为字面转义文本: %q", out)
	}
}

func TestForkInheritsRedactions(t *testing.T) {
	var parentBuf, childBuf bytes.Buffer
	parent := NewLogger("client")
	parent.Info = true
	parent.SetRedact(redactTestSecret)
	parent.SetOutput(&parentBuf) //Fork 继承输出目的地（脱敏随 secrets 一起继承）
	child := parent.Fork("tun")
	child.SetOutput(&childBuf) //子 logger 再定向只影响自己
	child.Infof("conn target %s", redactTestSecret+":443")
	if got := childBuf.String(); !strings.Contains(got, "conn target [redacted]:443") {
		t.Fatalf("Fork 输出未按 [redacted] 渲染: %q", got)
	}
	if got := parentBuf.String(); got != "" {
		t.Fatalf("子 logger 定向后父输出不应收到子日志: %q", got)
	}
}

func TestNoRedactionByDefault(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger("client")
	l.Info = true
	l.SetOutput(&buf)
	//未注册任何凭证：保持上游原行为——文本原样输出（含裸换行）
	l.Infof("raw %s", "line1\nline2")
	out := buf.String()
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("未注册凭证时行为应与上游一致（保留裸换行）: %q", out)
	}
	if !strings.Contains(out, "raw line1\nline2") {
		t.Fatalf("未注册凭证时输出被意外改写: %q", out)
	}
}
