package dialpolicy

// socks.go 把拨号策略接入 SOCKS CONNECT（设计 §4）：策略模式下每个 SSH
// channel 一个绑定该 channel ctx 的 socks5.Server，由 share/tunnel 的 socks
// 分支构建并对该 channel 的字节流调 ServeConn。
//
// go-socks5（armon，2016 版）的每请求处理从 context.Background() 起步、没有
// ServeConnContext，per-channel ctx 无法经它原生到达请求处理。本文件按其钩子
// 顺序（Resolver → Rules → Dial）用 ctx 传递每请求计划：
//
//	Resolver  直通（返回原 ctx 与 nil IP）——必须覆盖掉默认 DNSResolver，
//	          否则它会对 FQDN 做一次不受策略控制的解析并把结果填进拨号地址；
//	          真正的（唯一一次）解析在 Rules 阶段的 Policy.Plan 内完成
//	Rules     只放行 CONNECT；用 Policy.Plan 解析+比对白名单生成计划，放进
//	          返回的 ctx（key 为包内私有类型）；拒绝 → (ctx, false)，go-socks5
//	          回 ruleFailure；BIND/ASSOCIATE 不建计划直接拒绝
//	Dial      只从请求 ctx 取计划、按计划逐候选拨号；无计划/端口不符 → 拒绝
//
// 说明：计划为何建在 Rules 而非 Resolver——go-socks5 的 Resolver.Resolve 只
// 收到主机名、拿不到端口，而白名单条目可带端口（如 127.0.0.1:5173），无端口
// 无法正确过滤；Rules.Allow 是唯一同时见得到目标与端口的钩子，且它返回的 ctx
// 正是随后传给 Dial 的 ctx。安全不变量不变：整个请求只解析一次、计划只含
// 已验证字面 IP、无全局 map（并发请求各自携带各自计划，不串单）。

import (
	"context"
	"io"
	"log"
	"net"
	"strconv"

	"github.com/armon/go-socks5"
)

// planCtxKey 是请求 ctx 中拨号计划的键：包内私有空类型，包外无法构造同型
// key，其他包既不能伪造计划、也读不到它。
type planCtxKey struct{}

// planFromCtx 取出 Rules 放进请求 ctx 的计划；不存在返回 nil。
func planFromCtx(ctx context.Context) *Plan {
	plan, _ := ctx.Value(planCtxKey{}).(*Plan)
	return plan
}

// passthroughResolver 覆盖 go-socks5 默认的 DNSResolver：直通返回原 ctx 与
// nil IP。nil IP 让 dest.IP 保持为空，go-socks5 随后以 FQDN 形态把请求交给
// Rules——解析完全由 Plan 在 Rules 阶段做（单次、受白名单约束、进计划）。
type passthroughResolver struct{}

func (passthroughResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

// socksRules 实现 socks5.RuleSet：生成并传递每请求拨号计划。
type socksRules struct {
	p *Policy
	// channelCtx 是本 channel 的 SSH ctx。go-socks5 传进钩子的 ctx 从
	// context.Background() 起步、带不上它，故闭包捕获，用作 Plan 与
	// 返回 ctx 的父（见 Allow 内注释）。
	channelCtx context.Context
}

func (r socksRules) Allow(ctx context.Context, req *socks5.Request) (context.Context, bool) {
	if req.Command != socks5.ConnectCommand {
		//仅放行 CONNECT。BIND/ASSOCIATE 直接拒绝（回 ruleFailure），不建计划、
		//不做任何解析——上游 PermitAll 先放行再在实现层回 commandNotSupported，
		//策略下在此更早拒绝，语义一致且更省。
		//拒绝必须可审计（本文件头不变量）：目标串来自请求，与 Plan 出口同款
		//SafeTarget 渲染后落 Info 日志；DestAddr 缺失时记 unknown。
		target, ok := socksTargetHostPort(req)
		if !ok {
			target = "unknown"
		}
		r.p.log.Infof("[dial-policy] denied %s: socks command not allowed", SafeTarget(target))
		return ctx, false
	}
	hostPort, ok := socksTargetHostPort(req)
	if !ok {
		return ctx, false
	}
	//以 channelCtx 为父生成计划：DNS 受 channel 取消约束，计划总预算 =
	//DIAL_TIMEOUT 与 channelCtx 已有 deadline 的较早者（WithDeadline 语义）。
	plan, err := r.p.Plan(r.channelCtx, hostPort)
	if err != nil {
		//拒绝已由 Plan/deny 出口记 Info 日志（%q 转义目标串）；对端只看到
		//go-socks5 的 ruleFailure，不泄露白名单内容。
		return ctx, false
	}
	//计划放进"本钩子返回的 ctx"：go-socks5 把 Rules 返回的 ctx 原样传给
	//handleConnect→Dial，这是每请求计划唯一的传递通道。返回值以 channelCtx
	//为父，其后的逐候选拨号随之受 channel 取消约束。
	return context.WithValue(r.channelCtx, planCtxKey{}, plan), true
}

// socksTargetHostPort 从请求还原 host:port：FQDN 原样（解析在 Plan 内做）；
// IP 字面量经 net.IP.String() 规范化（v4-mapped 形态由 Plan 内 Unmap 处理）。
func socksTargetHostPort(req *socks5.Request) (string, bool) {
	d := req.DestAddr
	if d == nil {
		return "", false
	}
	host := d.FQDN
	if host == "" {
		if len(d.IP) == 0 {
			return "", false
		}
		host = d.IP.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(d.Port)), true
}

// NewSOCKSServer 为单个 SSH channel 构建策略 SOCKS 服务器。channelCtx 是该
// channel 的 SSH ctx（share/tunnel 的 handleSSHChannel 所持），DNS 与拨号以它
// 为取消源。
//
// ServeConnContext 缺失的限制（如实表述）：go-socks5 的 ServeConn/handleRequest
// 从 context.Background() 起步，channelCtx 到不了 greeting、认证、请求解析这些
// 前置阶段——它们不受 channel 取消影响，由 DIAL_TIMEOUT 总 deadline（随计划
// 生效）与对端行为收敛；从 Rules 钩子起本实现把 ctx 重新锚回 channelCtx，
// 其后的 DNS 与逐候选拨号可被 channel 取消。
//
// 日志：go-socks5 的原始日志（含未脱敏目标地址文本）一律丢弃（io.Discard），
// 策略自身的拒绝/放行日志统一走 dialpolicy 的出口（deny=Info、allow=Debug）。
func (p *Policy) NewSOCKSServer(channelCtx context.Context) *socks5.Server {
	if channelCtx == nil {
		channelCtx = context.Background()
	}
	rules := socksRules{p: p, channelCtx: channelCtx}
	server, _ := socks5.New(&socks5.Config{
		Logger:   log.New(io.Discard, "", 0),
		Resolver: passthroughResolver{},
		Rules:    rules,
		Dial:     p.dialPlanned,
	})
	//socks5.New 只做默认值填充、无失败路径（2016 版源码），error 恒为 nil，
	//故本方法不返回 error，此处可安全忽略。
	return server
}

// dialPlanned 是 socks5.Config.Dial：只从请求 ctx 取 Rules 放入的计划拨号，
// 不再做任何解析（计划的字面 IP 即全部候选）。
func (p *Policy) dialPlanned(ctx context.Context, network, addr string) (net.Conn, error) {
	plan := planFromCtx(ctx)
	if plan == nil {
		//正常链路 Rules 必先放计划；走到这里说明调用链被破坏——fail-closed。
		return nil, p.deny(addr, "socks dial without a plan in request context")
	}
	//端口复核：go-socks5 传入的拨号地址与计划同源（本实现无 Rewriter）；
	//不一致按拒绝处理，防止未来改动让请求与计划错位后被静默拨出。
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, p.deny(plan.Target, "socks dial addr is not host:port")
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port != plan.Port {
		return nil, p.deny(plan.Target, "socks dial port does not match the plan")
	}
	return p.DialPlan(ctx, network, plan)
}
