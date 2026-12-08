package e2e_test

import (
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	chclient "github.com/jpillora/chisel/client"
	chserver "github.com/jpillora/chisel/server"
)

// Dial policy wiring for the plain reverse TCP and reverse UDP paths:
// allowed targets connect. Denied TCP targets are rejected before dialing;
// denied UDP channels stay accepted but their datagrams are discarded, so
// targets see zero contact and the control session remains stable. With the
// policy disabled the upstream behavior is untouched. SOCKS channels are
// out of scope here.

// startEchoTargetTCP starts a counting raw TCP echo server bound to
// the given host. Binding a specific loopback address (127.0.0.2)
// makes the target real and individually addressable, so a deny below
// can only come from the policy, not from a dead endpoint. Each
// accepted connection increments the returned counter.
func startEchoTargetTCP(t *testing.T, host string) (port string, accepts *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	counter := &atomic.Int64{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			counter.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port), counter
}

// startEchoTargetUDP is startEchoTargetTCP for datagrams.
func startEchoTargetUDP(t *testing.T, host string) (port string, datagrams *atomic.Int64) {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUDP("udp", a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	counter := &atomic.Int64{}
	go func() {
		b := make([]byte, 65536)
		for {
			n, src, err := l.ReadFromUDP(b)
			if err != nil {
				return
			}
			counter.Add(1)
			l.WriteToUDP(b[:n], src)
		}
	}()
	return strconv.Itoa(l.LocalAddr().(*net.UDPAddr).Port), counter
}

// tcpRoundTripOnce sends payload through the tunnel and waits for the
// exact echo. On a denied channel the connection is closed by the
// server, so the read fails (EOF) and the error carries that fact.
func tcpRoundTripOnce(t *testing.T, bindPort, payload string) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+bindPort, time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(payload)); err != nil {
		return "", err
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, len(payload))
	n, err := conn.Read(b)
	if err != nil {
		return "", err
	}
	return string(b[:n]), nil
}

// udpEchoOnce sends a single datagram and reports whether the exact
// echo came back within wait.
func udpEchoOnce(t *testing.T, addr, payload string, wait time.Duration) bool {
	t.Helper()
	conn, err := net.DialTimeout("udp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, len(payload))
	n, err := conn.Read(b)
	return err == nil && string(b[:n]) == payload
}

// udpEchoPoll keeps sending the payload (a fresh datagram each round)
// until the exact echo comes back or the deadline passes. Polling
// absorbs reverse-remote bind timing without assuming that a single
// successful packet proves control-session stability.
func udpEchoPoll(t *testing.T, addr, payload string, deadline time.Duration) bool {
	t.Helper()
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		if udpEchoOnce(t, addr, payload, 300*time.Millisecond) {
			return true
		}
	}
	return false
}

func TestPolicyTCPAllow(t *testing.T) {
	targetPort, accepts := startEchoTargetTCP(t, "127.0.0.1")
	bindPort := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + bindPort + ":127.0.0.1:" + targetPort},
			DialAllow: []string{"127.0.0.1"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//let setup's readiness probe finish its own tunneled connection,
	//so the exact accept counts below only contain our round trip
	time.Sleep(250 * time.Millisecond)
	base := accepts.Load()
	got, err := tcpRoundTripOnce(t, bindPort, "foo")
	if err != nil {
		t.Fatalf("allowed target round trip failed: %v", err)
	}
	if got != "foo" {
		t.Fatalf("expected echo foo, got %q", got)
	}
	if n := accepts.Load() - base; n != 1 {
		t.Fatalf("expected exactly 1 target accept, got %d", n)
	}
}

func TestPolicyTCPDenyBeforeAccept(t *testing.T) {
	targetPort, accepts := startEchoTargetTCP(t, "127.0.0.2")
	//the target must be reachable on its own: the listener is up, so
	//the deny below can only come from the whitelist
	conn, err := net.DialTimeout("tcp", "127.0.0.2:"+targetPort, time.Second)
	if err != nil {
		t.Fatalf("target 127.0.0.2 should be directly reachable: %v", err)
	}
	conn.Close()
	bindPort := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + bindPort + ":127.0.0.2:" + targetPort},
			DialAllow: []string{"127.0.0.1"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//let setup's readiness probe finish its own tunneled connection,
	//so the exact accept counts below only contain our round trip
	time.Sleep(250 * time.Millisecond)
	base := accepts.Load()
	if _, err := tcpRoundTripOnce(t, bindPort, "foo"); err == nil {
		t.Fatal("connection to non-whitelisted target should have failed")
	}
	if n := accepts.Load() - base; n != 0 {
		t.Fatalf("denied target must see zero accepts, got %d", n)
	}
}

func TestPolicyTCPPortMismatch(t *testing.T) {
	targetPort, accepts := startEchoTargetTCP(t, "127.0.0.1")
	bindPort := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + bindPort + ":127.0.0.1:" + targetPort},
			DialAllow: []string{"127.0.0.1:9"}, //target port differs
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//let setup's readiness probe finish its own tunneled connection,
	//so the exact accept counts below only contain our round trip
	time.Sleep(250 * time.Millisecond)
	base := accepts.Load()
	if _, err := tcpRoundTripOnce(t, bindPort, "foo"); err == nil {
		t.Fatal("connection to a port outside the whitelist should have failed")
	}
	if n := accepts.Load() - base; n != 0 {
		t.Fatalf("denied target must see zero accepts, got %d", n)
	}
}

func TestPolicyUDPAllowDeny(t *testing.T) {
	allowTarget, allowCount := startEchoTargetUDP(t, "127.0.0.1")
	denyTarget, denyCount := startEchoTargetUDP(t, "127.0.0.2")
	//both listeners must be alive on their own before any tunnel
	//traffic, so the deny below is attributable to the policy alone
	if !udpEchoOnce(t, "127.0.0.1:"+allowTarget, "direct-allow", time.Second) {
		t.Fatal("allowed target not directly reachable")
	}
	if !udpEchoOnce(t, "127.0.0.2:"+denyTarget, "direct-deny", time.Second) {
		t.Fatal("denied target not directly reachable")
	}
	allowBind, denyBind := availableUDPPort(), availableUDPPort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{
				"R:" + allowBind + ":127.0.0.1:" + allowTarget + "/udp",
				"R:" + denyBind + ":127.0.0.2:" + denyTarget + "/udp",
			},
			DialAllow: []string{"127.0.0.1"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//poll the allowed remote until the reverse udp remotes are bound
	if !udpEchoPoll(t, "127.0.0.1:"+allowBind, "tunnel-warmup", 15*time.Second) {
		t.Fatal("allowed udp remote never came up")
	}
	afterWarmup := allowCount.Load()
	denyBase := denyCount.Load()
	//deny: datagrams to the denied remote are decoded and discarded on
	//the accepted SSH channel. The target is never resolved, dialed or sent to.
	if udpEchoOnce(t, "127.0.0.1:"+denyBind, "tunnel-deny", 500*time.Millisecond) {
		t.Fatal("denied udp remote echoed; datagrams were not discarded")
	}
	if n := denyCount.Load() - denyBase; n != 0 {
		t.Fatalf("denied udp target received %d datagrams via tunnel, want 0", n)
	}
	//The denied channel remains accepted and quiet, so allowed traffic
	//continues on the same SSH session without an EOF loop or reconnect.
	if !udpEchoPoll(t, "127.0.0.1:"+allowBind, "tunnel-after-deny", 15*time.Second) {
		t.Fatal("allowed udp remote stopped working after a deny")
	}
	if n := allowCount.Load() - afterWarmup; n < 1 {
		t.Fatalf("allowed udp target got no datagram after the deny")
	}
}

func TestPolicyDeniedUDPKeepsControlSessionStable(t *testing.T) {
	allowUDP, allowUDPCount := startEchoTargetUDP(t, "127.0.0.1")
	denyUDP, denyUDPCount := startEchoTargetUDP(t, "127.0.0.2")
	allowTCP, _ := startEchoTargetTCP(t, "127.0.0.1")
	allowBind, denyBind, tcpBind := availableUDPPort(), availableUDPPort(), availablePort()
	client := &chclient.Config{
		Remotes: []string{
			"R:" + allowBind + ":127.0.0.1:" + allowUDP + "/udp",
			"R:" + denyBind + ":127.0.0.2:" + denyUDP + "/udp",
			"R:" + tcpBind + ":127.0.0.1:" + allowTCP,
		},
		DialAllow:        []string{"127.0.0.1"},
		MinRetryInterval: 100 * time.Millisecond,
		MaxRetryInterval: 100 * time.Millisecond,
		MaxRetryCount:    -1,
	}
	_, connections := startCutableStack(t, &chserver.Config{Reverse: true}, client)
	if !udpEchoPoll(t, "127.0.0.1:"+allowBind, "stable-warmup", 15*time.Second) {
		t.Fatal("allowed UDP remote never came up")
	}
	if got, err := tcpRoundTripOnce(t, tcpBind, "stable-tcp-warmup"); err != nil || got != "stable-tcp-warmup" {
		t.Fatalf("allowed TCP remote never came up: %v", err)
	}
	baseConnections := connections.Load()
	denyBase := denyUDPCount.Load()
	allowBase := allowUDPCount.Load()
	var allowFailures atomic.Int64
	end := time.Now().Add(3500 * time.Millisecond)
	for round := 0; time.Now().Before(end); round++ {
		if !udpEchoOnce(t, "127.0.0.1:"+allowBind, "stable-allowed-udp", 200*time.Millisecond) {
			allowFailures.Add(1)
		}
		if got, err := tcpRoundTripOnce(t, tcpBind, "stable-allowed-tcp"); err != nil || got != "stable-allowed-tcp" {
			allowFailures.Add(1)
		}
		if udpEchoOnce(t, "127.0.0.1:"+denyBind, "stable-denied-udp", 30*time.Millisecond) {
			t.Error("denied UDP remote echoed a datagram")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := connections.Load(); got != baseConnections {
		t.Errorf("control connection count changed from %d to %d during denied UDP traffic; want one stable SSH session", baseConnections, got)
	}
	if got := allowFailures.Load(); got != 0 {
		t.Errorf("allowed TCP/UDP traffic failed %d times during three-second denied UDP window", got)
	}
	if got := allowUDPCount.Load() - allowBase; got == 0 {
		t.Error("allowed UDP target received no traffic during stability window")
	}
	if got := denyUDPCount.Load() - denyBase; got != 0 {
		t.Errorf("denied UDP target received %d datagrams, want zero", got)
	}
}

func TestPolicyDisabledUpstreamBehavior(t *testing.T) {
	tcpTarget, tcpAccepts := startEchoTargetTCP(t, "127.0.0.2")
	udpTarget, udpCount := startEchoTargetUDP(t, "127.0.0.2")
	if !udpEchoOnce(t, "127.0.0.2:"+udpTarget, "direct-upstream", time.Second) {
		t.Fatal("upstream target not directly reachable")
	}
	tcpBind := availablePort()
	udpBind := availableUDPPort()
	//no DialAllow: same non-whitelisted target, upstream decides —
	//and the upstream decision is to connect (the control group for
	//the deny tests above)
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{
				"R:" + tcpBind + ":127.0.0.2:" + tcpTarget,
				"R:" + udpBind + ":127.0.0.2:" + udpTarget + "/udp",
			},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//let setup's readiness probe finish its own tunneled connection,
	//so the exact accept count below only contains our round trip
	time.Sleep(250 * time.Millisecond)
	tcpBase := tcpAccepts.Load()
	got, err := tcpRoundTripOnce(t, tcpBind, "foo")
	if err != nil {
		t.Fatalf("upstream behavior should connect to a live target: %v", err)
	}
	if got != "foo" {
		t.Fatalf("expected echo foo, got %q", got)
	}
	if n := tcpAccepts.Load() - tcpBase; n != 1 {
		t.Fatalf("expected exactly 1 target accept, got %d", n)
	}
	//udp flows too, and keep flowing on later datagrams (the channel
	//stays alive: no deny anywhere)
	if !udpEchoPoll(t, "127.0.0.1:"+udpBind, "tunnel-upstream-1", 5*time.Second) {
		t.Fatal("upstream udp remote should forward datagrams")
	}
	if !udpEchoOnce(t, "127.0.0.1:"+udpBind, "tunnel-upstream-2", 2*time.Second) {
		t.Fatal("upstream udp remote should forward datagrams repeatedly")
	}
	if udpCount.Load() < 1 {
		t.Fatalf("upstream udp target received no datagrams via tunnel")
	}
}
