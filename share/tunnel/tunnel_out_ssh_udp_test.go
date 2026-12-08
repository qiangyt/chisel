package tunnel

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jpillora/chisel/share/cio"
	"github.com/jpillora/chisel/share/dialpolicy"
)

// TestUDPSweepWriteOnly verifies that only stale write-only connections
// are swept; fresh write-only conns and reader-owned conns must remain.
// TestUDPSweepWriteOnly verifies that only stale write-only connections
// are swept; fresh write-only conns and reader-owned conns must remain.
func TestUDPSweepWriteOnly(t *testing.T) {
	pipe := func() net.Conn {
		a, _ := net.Pipe()
		return a
	}
	now := time.Now()
	cs := &udpConns{
		Logger: cio.NewLogger("test"),
		m: map[string]*udpConn{
			"stale":  {id: "stale", Conn: pipe(), writeOnly: true, lastWrite: now.Add(-time.Minute)},
			"fresh":  {id: "fresh", Conn: pipe(), writeOnly: true, lastWrite: now},
			"reader": {id: "reader", Conn: pipe()},
		},
	}
	cs.sweepWriteOnly(now.Add(-30 * time.Second))
	if _, ok := cs.m["stale"]; ok {
		t.Fatal("stale write-only conn was not swept")
	}
	if _, ok := cs.m["fresh"]; !ok {
		t.Fatal("fresh write-only conn was wrongly swept")
	}
	if _, ok := cs.m["reader"]; !ok {
		t.Fatal("reader conn was wrongly swept")
	}
}

func TestUDPMappedUnspecifiedZeroContact(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer listener.Close()
	var datagrams atomic.Int32
	go func() {
		buf := make([]byte, 128)
		for {
			if _, _, err := listener.ReadFromUDP(buf); err != nil {
				return
			}
			datagrams.Add(1)
		}
	}()

	p, err := dialpolicy.New([]string{"0.0.0.0/0"}, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	target := net.JoinHostPort("::ffff:0.0.0.0", strconv.Itoa(listener.LocalAddr().(*net.UDPAddr).Port))
	plan, planErr := p.Plan(context.Background(), target)
	if planErr == nil {
		t.Error("Plan(mapped unspecified) succeeded, want pre-dial denial")
		cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
		conn, _, dialErr := cs.dialPlan(context.Background(), "mapped", target, p, plan)
		if dialErr == nil {
			_, _ = conn.Write([]byte("must-not-arrive"))
			conn.Close()
		}
	}
	time.Sleep(100 * time.Millisecond)
	if got := datagrams.Load(); got != 0 {
		t.Errorf("production UDP sent %d datagrams to mapped unspecified target, want zero", got)
	}
}

func newUDPHandlerForPackets(t *testing.T, cs *udpConns, policy *dialpolicy.Policy, plan *dialpolicy.Plan, hostPort string, packets ...udpPacket) *udpHandler {
	t.Helper()
	var stream bytes.Buffer
	encoder := gob.NewEncoder(&stream)
	for _, packet := range packets {
		if err := encoder.Encode(packet); err != nil {
			t.Fatalf("gob encode: %v", err)
		}
	}
	return &udpHandler{
		Logger:   cio.NewLogger("test"),
		ctx:      context.Background(),
		hostPort: hostPort,
		policy:   policy,
		plan:     plan,
		udpChannel: &udpChannel{
			r: gob.NewDecoder(&stream),
			w: gob.NewEncoder(io.Discard),
		},
		udpConns: cs,
		maxMTU:   9012,
		maxConns: 0,
		deadline: 5 * time.Second,
	}
}

func TestUDPDeniedPolicyOnlyDecodesAndDiscards(t *testing.T) {
	p, err := dialpolicy.New([]string{"loopback"}, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var dialCalls atomic.Int32
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	cs.dialPolicy = func(context.Context, *dialpolicy.Policy, *dialpolicy.Plan) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("denied flow must not dial")
	}
	h := newUDPHandlerForPackets(t, cs, p, nil, "127.0.0.1:9999",
		udpPacket{Src: "denied-1", Payload: []byte("first")},
		udpPacket{Src: "denied-2", Payload: []byte("second")},
	)
	for i := 0; i < 2; i++ {
		if err := h.handleWrite(&udpPacket{}); err != nil {
			t.Fatalf("denied packet %d returned %v; want decode-and-discard with a live channel", i, err)
		}
	}
	if got := dialCalls.Load(); got != 0 {
		t.Errorf("denied UDP made %d policy dials, want zero", got)
	}
	if got := cs.len(); got != 0 {
		t.Errorf("denied UDP installed %d flow connections, want zero", got)
	}
}

func TestUDPPolicyDialFailureRetriesOnSameChannel(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer listener.Close()
	target := listener.LocalAddr().String()
	p, err := dialpolicy.New([]string{"loopback"}, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plan, err := p.Plan(context.Background(), target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	var dialCalls atomic.Int32
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	defer cs.closeAll()
	cs.dialPolicy = func(context.Context, *dialpolicy.Policy, *dialpolicy.Plan) (net.Conn, error) {
		if dialCalls.Add(1) == 1 {
			return nil, errors.New("injected first flow dial failure")
		}
		return net.Dial("udp", target)
	}
	h := newUDPHandlerForPackets(t, cs, p, plan, target,
		udpPacket{Src: "same-flow", Payload: []byte("drop-first")},
		udpPacket{Src: "same-flow", Payload: []byte("retry-second")},
		udpPacket{Src: "same-flow", Payload: []byte("cached-third")},
	)
	if err := h.handleWrite(&udpPacket{}); err != nil {
		t.Fatalf("first policy dial failure escaped handleWrite and would close the channel: %v", err)
	}
	if got := cs.len(); got != 0 {
		t.Fatalf("failed first dial installed %d connections, want zero", got)
	}
	if err := h.handleWrite(&udpPacket{}); err != nil {
		t.Fatalf("later packet on same channel failed: %v", err)
	}
	if err := h.handleWrite(&udpPacket{}); err != nil {
		t.Fatalf("cached flow on same channel failed: %v", err)
	}
	if got := dialCalls.Load(); got != 2 {
		t.Errorf("dial calls = %d, want exactly two (first failure, later retry, then cache)", got)
	}
	for _, want := range []string{"retry-second", "cached-third"} {
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 128)
		n, _, err := listener.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("target did not receive %q: %v", want, err)
		}
		if got := string(buf[:n]); got != want {
			t.Fatalf("target payload = %q, want %q; failed first packet must not be sent", got, want)
		}
	}
}

func TestUDPNewFlowRejectsWithdrawnLocalPlan(t *testing.T) {
	local := netip.MustParseAddr("192.0.2.10")
	current := []netip.Addr{local}
	p, err := dialpolicy.New([]string{"local"}, "", nil, nil, func() ([]netip.Addr, error) {
		return append([]netip.Addr(nil), current...), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	target := local.String() + ":9999"
	plan, err := p.Plan(context.Background(), target)
	if err != nil {
		t.Fatalf("initial Plan: %v", err)
	}
	current = nil
	var dialCalls atomic.Int32
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	cs.dialPolicy = func(context.Context, *dialpolicy.Policy, *dialpolicy.Plan) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("must not reach policy dial")
	}
	conn, _, err := cs.dialPlan(context.Background(), "new-flow-after-withdrawal", target, p, plan)
	if err == nil || conn != nil {
		t.Fatalf("new flow with withdrawn local plan = (%v, %v), want (nil, DenyError)", conn, err)
	}
	if got := dialCalls.Load(); got != 0 {
		t.Errorf("withdrawn local candidate reached policy dial %d times; new flow must send nothing", got)
	}
}

func TestUDPStaleLocalDeniesAndExplicitIPRefreshDials(t *testing.T) {
	// 生产路径（无 hook 注入）：同一策略下，local 候选被撤回的旧计划拒绝且真实
	// 监听者零接触；同一策略里显式 IP 计划的刷新不受 local 复核影响，仍然真实拨通。
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer listener.Close()
	liveTarget := listener.LocalAddr().String()
	local := netip.MustParseAddr("192.0.2.10")
	current := []netip.Addr{local}
	p, err := dialpolicy.New([]string{"local", "127.0.0.1"}, "", nil, nil, func() ([]netip.Addr, error) {
		return append([]netip.Addr(nil), current...), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	staleLocalTarget := local.String() + ":9999"
	stalePlan, err := p.Plan(context.Background(), staleLocalTarget)
	if err != nil {
		t.Fatalf("initial local Plan: %v", err)
	}
	livePlan, err := p.Plan(context.Background(), liveTarget)
	if err != nil {
		t.Fatalf("initial explicit-IP Plan: %v", err)
	}
	current = nil // 本机地址撤回：local 快照里的 192.0.2.10 失去授权
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	defer cs.closeAll()

	flowConn, _, err := cs.dialPlan(context.Background(), "stale-local-flow", staleLocalTarget, p, stalePlan)
	if err == nil {
		flowConn.Close()
		t.Fatal("dialPlan with withdrawn local plan succeeded, want DenyError")
	}
	if got := cs.len(); got != 0 {
		t.Errorf("denied stale-local flow installed %d connections, want zero", got)
	}
	if err := listener.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 128)
	if n, _, rerr := listener.ReadFromUDP(buf); rerr == nil {
		t.Fatalf("real listener received %q from the denied stale-local flow, want nothing", buf[:n])
	}

	conn, exists, err := cs.dialPlan(context.Background(), "explicit-ip-flow", liveTarget, p, livePlan)
	if err != nil || exists {
		t.Fatalf("explicit-IP plan refresh after local withdrawal = (exists=%v, err=%v), want fresh flow success", exists, err)
	}
	if _, err := conn.Write([]byte("explicit-refresh")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("listener never received the explicit-IP flow datagram: %v", err)
	}
	if got := string(buf[:n]); got != "explicit-refresh" {
		t.Errorf("listener payload = %q, want explicit-refresh", got)
	}
}

type closeTrackedUDPConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackedUDPConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestUDPDialOutsideLockAndCloseAllDuringDial(t *testing.T) {
	p, err := dialpolicy.New([]string{"loopback"}, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plan, err := p.Plan(context.Background(), "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	local, peer := net.Pipe()
	defer peer.Close()
	tracked := &closeTrackedUDPConn{Conn: local}
	entered := make(chan struct{})
	release := make(chan struct{})
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	cs.dialPolicy = func(context.Context, *dialpolicy.Policy, *dialpolicy.Plan) (net.Conn, error) {
		close(entered)
		<-release
		return tracked, nil
	}
	type dialResult struct {
		conn *udpConn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, _, err := cs.dialPlan(context.Background(), "blocked-flow", "127.0.0.1:9999", p, plan)
		result <- dialResult{conn: conn, err: err}
	}()
	<-entered
	lenDone := make(chan struct{})
	go func() {
		cs.len()
		close(lenDone)
	}()
	select {
	case <-lenDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("udpConns map lock remained held during policy dial")
	}
	closeDone := make(chan struct{})
	go func() {
		cs.closeAll()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("closeAll blocked behind in-progress policy dial")
	}
	close(release)
	select {
	case got := <-result:
		if got.err == nil || got.conn != nil {
			t.Errorf("dial completing after closeAll = (%v, %v), want (nil, closed error)", got.conn, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not finish after release")
	}
	if !tracked.closed.Load() {
		t.Error("connection completing after closeAll was leaked instead of closed")
	}
	if got := cs.len(); got != 0 {
		t.Errorf("closeAll-during-dial installed %d connections, want zero", got)
	}
}

func TestUDPProductionPolicyDial(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer listener.Close()
	target := listener.LocalAddr().String()
	t.Setenv("CHISEL_DIAL_TIMEOUT", "40ms")
	p, err := dialpolicy.New([]string{"loopback"}, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plan, err := p.Plan(context.Background(), target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	time.Sleep(80 * time.Millisecond) // old channel plan expired; first flow must receive a fresh deadline
	cs := &udpConns{Logger: cio.NewLogger("test"), m: map[string]*udpConn{}}
	defer cs.closeAll()
	conn, exists, err := cs.dialPlan(context.Background(), "production-flow", target, p, plan)
	if err != nil || exists {
		t.Fatalf("production policy dial = (exists=%v, err=%v), want first-flow success", exists, err)
	}
	if _, err := conn.Write([]byte("production-policy")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 128)
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("target read: %v", err)
	}
	if got := string(buf[:n]); got != "production-policy" {
		t.Errorf("target payload = %q, want production-policy", got)
	}
}
