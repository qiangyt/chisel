package dialpolicy

// safetarget.go 提供不可信 host:port 的日志安全渲染（设计 §6 4.8）：
// 目标串由 server 可控的请求带来，其中可能嵌入它已学到的客户端凭证。
// deny/allow 等面向目标的日志行一律经 SafeTarget 渲染：
//   - IP 字面量（含 v4-mapped）→ 规范化后的 ip:port（本就是要连的地址，可直接示人）；
//   - hostname → "hmac=<8 位小写十六进制>:port"——原文不可还原，同进程内
//     同一 hostname 渲染稳定（排查时对得上号），跨进程/跨重启不可关联；
//   - 拆不出 host:port 或端口非法 → 整串 EscapeTarget（%q 转义 + 截断）。
// 它只作用于本地日志；回给对端的文案恒为 "access denied"，与渲染无关。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
)

// safeTargetKey 是进程级随机 HMAC 密钥，进程内生成一次。
var (
	safeTargetKeyOnce sync.Once
	safeTargetKey     []byte
)

// safeTargetKeyBytes 取（并按需生成）HMAC 密钥。crypto/rand 读取失败意味着
// 系统熵源不可用，此时无法给出不可逆渲染，返回 nil 让调用方回退到全转义形态。
func safeTargetKeyBytes() []byte {
	safeTargetKeyOnce.Do(func() {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			k = nil
		}
		safeTargetKey = k
	})
	return safeTargetKey
}

// SafeTarget 把不可信 host:port 渲染成单行、不含原文的日志安全形态。
// 渲染是确定性的：同一输入在同一进程内恒得到同一输出。
func SafeTarget(hostPort string) string {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return EscapeTarget(hostPort)
	}
	if _, perr := parsePort(portStr); perr != nil {
		return EscapeTarget(hostPort)
	}
	if a, aerr := netip.ParseAddr(host); aerr == nil {
		return net.JoinHostPort(a.Unmap().String(), portStr)
	}
	key := safeTargetKeyBytes()
	if key == nil {
		return EscapeTarget(hostPort)
	}
	sum := hmac.New(sha256.New, key)
	sum.Write([]byte(host))
	digest := hex.EncodeToString(sum.Sum(nil))[:8]
	return "hmac=" + digest + ":" + portStr
}
