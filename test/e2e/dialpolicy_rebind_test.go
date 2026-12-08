package e2e_test

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	chclient "github.com/jpillora/chisel/client"
	chserver "github.com/jpillora/chisel/server"
	"github.com/jpillora/chisel/share/settings"
)

// Real-DNS rebinding suite: every case resolves target hostnames through a
// local DNS server (dnsserver_test.go) via client.Config.ResolveDialTargets,
// and asserts the dial policy filters the addresses of *that* resolution —
// mixed answers only ever reach the allowed IP, denied/failed resolutions
// reach nothing, and answers that change between requests are filtered per
// request. The reconnect case additionally proves the policy survives a
// severed control connection, and the concurrency case proves each request
// gets its own resolution and plan.

// startPairedEchoTargetsTCP starts counting echo listeners on the same port
// across two loopback addresses. A hostname remote names exactly one port,
// so the mixed-resolution cases need both candidate IPs listening there;
// binding specific addresses (not a wildcard) keeps the two listeners
// individually addressable. Each accepted connection increments its side's
// counter.
func startPairedEchoTargetsTCP(t *testing.T) (port int, allow, deny *atomic.Int64) {
	t.Helper()
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = first.Addr().(*net.TCPAddr).Port
	second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close(); second.Close() })
	allow, deny = &atomic.Int64{}, &atomic.Int64{}
	serveEchoTCP(first, allow)
	serveEchoTCP(second, deny)
	return port, allow, deny
}

func serveEchoTCP(l net.Listener, counter *atomic.Int64) {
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
}

// startPairedEchoTargetsUDP is startPairedEchoTargetsTCP for datagrams.
func startPairedEchoTargetsUDP(t *testing.T) (port int, allow, deny *atomic.Int64) {
	t.Helper()
	first, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port = first.LocalAddr().(*net.UDPAddr).Port
	second, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.IPv4(127, 0, 0, 2),
		Port: port,
	})
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close(); second.Close() })
	allow, deny = &atomic.Int64{}, &atomic.Int64{}
	serveEchoUDP(first, allow)
	serveEchoUDP(second, deny)
	return port, allow, deny
}

func serveEchoUDP(l *net.UDPConn, counter *atomic.Int64) {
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
}

// controlConnCutter tracks the client's control connection (captured through
// a DialContext wrapper) so a test can sever it from the outside and force
// the client's own connection loop to reconnect.
type controlConnCutter struct {
	mu          sync.Mutex
	conn        net.Conn
	connections atomic.Int64
}

func (c *controlConnCutter) track(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn = conn
	c.connections.Add(1)
}

func (c *controlConnCutter) cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
	}
}

// startCutableStack starts a reverse-enabled server and the given client on
// independent contexts (a shared root context would cancel one side when the
// other's Wait returns, which a reconnect test cannot afford) and registers
// the teardown as test cleanup. It waits for the client to connect and for
// every reverse remote to be bound. The returned func severs the current
// control connection; the counter records successful control dials so tests
// can also assert that no reconnect occurred.
func startCutableStack(t *testing.T, server *chserver.Config, client *chclient.Config) (cut func(), connections *atomic.Int64) {
	t.Helper()
	cutter := &controlConnCutter{}
	inner := client.DialContext
	client.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dial := inner
		if dial == nil {
			var d net.Dialer
			dial = d.DialContext
		}
		conn, err := dial(ctx, network, addr)
		if err == nil {
			cutter.track(conn)
		}
		return conn, err
	}
	serverCtx, serverCancel := context.WithCancel(context.Background())
	clientCtx, clientCancel := context.WithCancel(context.Background())
	var s *chserver.Server
	var c *chclient.Client
	teardown := func() {
		clientCancel()
		serverCancel()
		if c != nil {
			c.Wait()
		}
		if s != nil {
			s.Wait()
		}
	}
	var err error
	s, err = chserver.NewServer(server)
	if err != nil {
		t.Fatal(err)
	}
	s.Debug = debug
	port := availablePort()
	if err := s.StartContext(serverCtx, "127.0.0.1", port); err != nil {
		t.Fatal(err)
	}
	client.Fingerprint = s.GetFingerprint()
	client.Server = "http://127.0.0.1:" + port
	c, err = chclient.NewClient(client)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(clientCtx); err != nil {
		t.Fatal(err)
	}
	if !c.Ready(clientCtx) {
		t.Fatal("client never connected to the server")
	}
	waitReverseRemotesBound(t, client.Remotes)
	t.Cleanup(teardown)
	return cutter.cut, &cutter.connections
}

// waitReverseRemotesBound probes every remote's local listener the same way
// setup_test.go does, so tests only run their traffic after the server has
// bound the reverse remotes from the latest handshake.
func waitReverseRemotesBound(t *testing.T, remotes []string) {
	t.Helper()
	for _, s := range remotes {
		r, err := settings.DecodeRemote(s)
		if err != nil || r.Stdio || r.LocalProto != "tcp" {
			continue
		}
		addr := "127.0.0.1:" + r.LocalPort
		bound := false
		for i := 0; i < 100; i++ {
			conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if err == nil {
				conn.Close()
				bound = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !bound {
			t.Fatalf("reverse remote %s never bound", s)
		}
	}
}

// waitTCPTunnelUp polls a tunnel round trip until the client has reconnected
// and the reverse remote is bound again, or the deadline passes.
func waitTCPTunnelUp(t *testing.T, bindPort, payload string, deadline time.Duration) {
	t.Helper()
	var lastErr error
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		_, err := tcpRoundTripOnce(t, bindPort, payload)
		if err == nil {
			return
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("tunnel never came back up within %s: %v", deadline, lastErr)
}

func TestDNSRebindTCPMixedResolution(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsTCP(t)
	//both candidate IPs listen on the same port; only 127.0.0.1 is allowed
	records.set("mixed.test", "127.0.0.1", "127.0.0.2")
	bind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + bind + ":mixed.test:" + strconv.Itoa(port)},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//let setup's readiness probe finish its own tunneled connection,
	//so the exact accept counts below only contain our round trip
	time.Sleep(250 * time.Millisecond)
	allowBase, denyBase := allow.Load(), deny.Load()
	got, err := tcpRoundTripOnce(t, bind, "mixed-tcp")
	if err != nil {
		t.Fatalf("mixed resolution must reach the allowed side: %v", err)
	}
	if got != "mixed-tcp" {
		t.Fatalf("expected echo mixed-tcp, got %q", got)
	}
	if n := allow.Load() - allowBase; n != 1 {
		t.Fatalf("allowed side must see exactly 1 accept, got %d", n)
	}
	if n := deny.Load() - denyBase; n != 0 {
		t.Fatalf("denied side of a mixed resolution got %d accepts, want 0", n)
	}
}

func TestDNSRebindSOCKSMixedResolution(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsTCP(t)
	records.set("mixed.test", "127.0.0.1", "127.0.0.2")
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + socksBind + ":socks"},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind
	c, rep := socksEntryRequestPoll(t, entry, 0x01, "mixed.test", port)
	if rep != 0x00 {
		t.Fatalf("mixed resolution CONNECT REP = 0x%02x, want 0x00", rep)
	}
	socksEchoRoundTrip(t, c, "socks-mixed")
	c.Close()
	if n := allow.Load(); n != 1 {
		t.Fatalf("allowed side must see exactly 1 accept, got %d", n)
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("denied side of a mixed resolution got %d accepts, want 0", n)
	}
}

func TestDNSRebindUDPMixedResolution(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsUDP(t)
	records.set("mixed.test", "127.0.0.1", "127.0.0.2")
	udpBind := availableUDPPort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + udpBind + ":mixed.test:" + strconv.Itoa(port) + "/udp"},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	//poll until the remote is bound and the first datagram echoes
	if !udpEchoPoll(t, "127.0.0.1:"+udpBind, "mixed-udp", 15*time.Second) {
		t.Fatal("mixed-resolution udp remote never echoed")
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("denied side of a mixed resolution got %d datagrams, want 0", n)
	}
	allowBase := allow.Load()
	if !udpEchoOnce(t, "127.0.0.1:"+udpBind, "mixed-udp-2", 2*time.Second) {
		t.Fatal("mixed-resolution udp remote stopped echoing")
	}
	if n := allow.Load() - allowBase; n != 1 {
		t.Fatalf("allowed side must see exactly 1 datagram, got %d", n)
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("denied side of a mixed resolution got %d datagrams, want 0", n)
	}
}

func TestDNSRebindAllDenied(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsTCP(t)
	//neither candidate IP is in the whitelist, so both entries must fail
	records.set("denied.test", "127.0.0.1", "127.0.0.2")
	tcpBind, socksBind := availablePort(), availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{
				"R:" + tcpBind + ":denied.test:" + strconv.Itoa(port),
				"R:" + socksBind + ":socks",
			},
			DialAllow:          []string{"127.0.0.9"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	time.Sleep(250 * time.Millisecond)
	allowBase, denyBase := allow.Load(), deny.Load()
	//tcp entry: the resolution succeeds but every candidate is denied
	if _, err := tcpRoundTripOnce(t, tcpBind, "denied-tcp"); err == nil {
		t.Fatal("connection to a fully denied resolution should have failed")
	}
	//socks entry: same answers, CONNECT answers ruleFailure
	c, rep := socksEntryRequestPoll(t, "127.0.0.1:"+socksBind, 0x01, "denied.test", port)
	if rep != 0x02 {
		t.Fatalf("fully denied CONNECT REP = 0x%02x, want 0x02 (ruleFailure)", rep)
	}
	c.Close()
	if n := allow.Load() - allowBase; n != 0 {
		t.Fatalf("fully denied resolution reached the allowed side %d times, want 0", n)
	}
	if n := deny.Load() - denyBase; n != 0 {
		t.Fatalf("fully denied resolution reached the denied side %d times, want 0", n)
	}
}

func TestDNSRebindResolveFailure(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, accepts := startEchoTargetTCP(t, "127.0.0.1")
	//"servfail.test" is never configured: the server answers SERVFAIL
	//"empty.test" is configured with zero answers: NOERROR, no records
	records.set("empty.test")
	bind1, bind2 := availablePort(), availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{
				"R:" + bind1 + ":servfail.test:" + port,
				"R:" + bind2 + ":empty.test:" + port,
			},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	time.Sleep(250 * time.Millisecond)
	base := accepts.Load()
	if _, err := tcpRoundTripOnce(t, bind1, "servfail"); err == nil {
		t.Fatal("a SERVFAIL resolution must fail the connection")
	}
	if _, err := tcpRoundTripOnce(t, bind2, "empty"); err == nil {
		t.Fatal("a resolution with zero records must fail the connection")
	}
	if n := accepts.Load() - base; n != 0 {
		t.Fatalf("failed resolutions must dial nothing, got %d accepts", n)
	}
}

func TestDNSRebindAnswerDriftTCP(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsTCP(t)
	records.set("drift.test", "127.0.0.1")
	bind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + bind + ":drift.test:" + strconv.Itoa(port)},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	time.Sleep(250 * time.Millisecond)
	//round 1: answers {allowed} — connects
	allowBase, denyBase := allow.Load(), deny.Load()
	if got, err := tcpRoundTripOnce(t, bind, "drift-tcp-1"); err != nil || got != "drift-tcp-1" {
		t.Fatalf("round 1 (allowed answers) must connect: %v", err)
	}
	if n := allow.Load() - allowBase; n != 1 {
		t.Fatalf("round 1: allowed side must see exactly 1 accept, got %d", n)
	}
	//round 2: the same name now resolves to the denied IP only —
	//the connection must be filtered by the fresh answers
	records.set("drift.test", "127.0.0.2")
	if _, err := tcpRoundTripOnce(t, bind, "drift-tcp-2"); err == nil {
		t.Fatal("round 2 (denied answers) must fail the connection")
	}
	if n := allow.Load() - allowBase; n != 1 {
		t.Fatalf("round 2: allowed side got extra accepts, want none")
	}
	if n := deny.Load() - denyBase; n != 0 {
		t.Fatalf("round 2: denied side got %d accepts, want 0", n)
	}
	//round 3: answers {allowed, denied} — still only the allowed side
	records.set("drift.test", "127.0.0.1", "127.0.0.2")
	if got, err := tcpRoundTripOnce(t, bind, "drift-tcp-3"); err != nil || got != "drift-tcp-3" {
		t.Fatalf("round 3 (mixed answers) must reach the allowed side: %v", err)
	}
	if n := allow.Load() - allowBase; n != 2 {
		t.Fatalf("round 3: allowed side must see its 2nd accept, got %d total delta", n)
	}
	if n := deny.Load() - denyBase; n != 0 {
		t.Fatalf("round 3: denied side got %d accepts, want 0", n)
	}
}

func TestDNSRebindAnswerDriftSOCKS(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsTCP(t)
	records.set("driftsocks.test", "127.0.0.1")
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + socksBind + ":socks"},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind
	//round 1: answers {allowed} — CONNECT succeeds
	c, rep := socksEntryRequestPoll(t, entry, 0x01, "driftsocks.test", port)
	if rep != 0x00 {
		t.Fatalf("round 1 CONNECT REP = 0x%02x, want 0x00", rep)
	}
	socksEchoRoundTrip(t, c, "drift-socks-1")
	c.Close()
	if n := allow.Load(); n != 1 {
		t.Fatalf("round 1: allowed side must see exactly 1 accept, got %d", n)
	}
	//round 2: answers flip to the denied IP — ruleFailure, nothing dials
	records.set("driftsocks.test", "127.0.0.2")
	c2, rep2 := socksEntryRequestPoll(t, entry, 0x01, "driftsocks.test", port)
	if rep2 != 0x02 {
		t.Fatalf("round 2 CONNECT REP = 0x%02x, want 0x02 (ruleFailure)", rep2)
	}
	c2.Close()
	if n := allow.Load(); n != 1 {
		t.Fatalf("round 2: allowed side got extra accepts, want none")
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("round 2: denied side got %d accepts, want 0", n)
	}
	//round 3: mixed answers — CONNECT succeeds, allowed side only
	records.set("driftsocks.test", "127.0.0.1", "127.0.0.2")
	c3, rep3 := socksEntryRequestPoll(t, entry, 0x01, "driftsocks.test", port)
	if rep3 != 0x00 {
		t.Fatalf("round 3 CONNECT REP = 0x%02x, want 0x00", rep3)
	}
	socksEchoRoundTrip(t, c3, "drift-socks-3")
	c3.Close()
	if n := allow.Load(); n != 2 {
		t.Fatalf("round 3: allowed side must see its 2nd accept, got %d", n)
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("round 3: denied side got %d accepts, want 0", n)
	}
}

func TestDNSRebindAnswerDriftUDP(t *testing.T) {
	resolver, records := startTestDNS(t)
	port, allow, deny := startPairedEchoTargetsUDP(t)
	//a plain TCP remote as the reconnect liveness probe: a denied UDP
	//channel leaves unstable downstream behavior (upstream errgroup
	//partial cancellation), so the reconnect wait cannot poll over UDP
	probePort, _ := startEchoTargetTCP(t, "127.0.0.1")
	udpBind, probeBind := availableUDPPort(), availablePort()
	records.set("driftudp.test", "127.0.0.1")
	client := &chclient.Config{
		Remotes: []string{
			"R:" + udpBind + ":driftudp.test:" + strconv.Itoa(port) + "/udp",
			"R:" + probeBind + ":127.0.0.1:" + probePort,
		},
		DialAllow:          []string{"127.0.0.1"},
		ResolveDialTargets: resolver.LookupHost,
		MinRetryInterval:   200 * time.Millisecond,
		MaxRetryInterval:   200 * time.Millisecond,
		MaxRetryCount:      -1,
	}
	cut, _ := startCutableStack(t, &chserver.Config{Reverse: true}, client)
	//round 1: answers {allowed} — the channel opens with that plan
	if !udpEchoPoll(t, "127.0.0.1:"+udpBind, "drift-udp-1", 15*time.Second) {
		t.Fatal("round 1 (allowed answers) never echoed")
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("round 1: denied side got %d datagrams, want 0", n)
	}
	allowBase := allow.Load()
	//round 2: answers flip to the denied IP while the channel is open —
	//the channel keeps its vetted plan (no per-datagram re-resolution,
	//which is the anti-rebinding property), so the flow still reaches
	//the allowed side and nothing lands on the denied side
	records.set("driftudp.test", "127.0.0.2")
	if !udpEchoOnce(t, "127.0.0.1:"+udpBind, "drift-udp-2", 2*time.Second) {
		t.Fatal("round 2: the open channel must keep serving its own plan")
	}
	if n := allow.Load() - allowBase; n != 1 {
		t.Fatalf("round 2: allowed side must see exactly 1 datagram, got %d", n)
	}
	if n := deny.Load(); n != 0 {
		t.Fatalf("round 2: denied side got %d datagrams, want 0", n)
	}
	//round 3: sever the control connection — the client reconnects and
	//the server rebinds the remote, so the next datagram opens a fresh
	//channel whose plan is built from the new answers {denied}. Its SSH
	//channel is accepted for session stability, but every datagram is
	//discarded and neither candidate is contacted.
	cut()
	waitTCPTunnelUp(t, probeBind, "drift-udp-reconnect", 15*time.Second)
	round3AllowBase, round3DenyBase := allow.Load(), deny.Load()
	udpEchoOnce(t, "127.0.0.1:"+udpBind, "drift-udp-3", time.Second)
	if n := allow.Load() - round3AllowBase; n != 0 {
		t.Fatalf("round 3: stale/new plan reached the allowed side %d times, want 0", n)
	}
	if n := deny.Load() - round3DenyBase; n != 0 {
		t.Fatalf("round 3: fresh resolution to a denied IP must dial nothing, got %d datagrams", n)
	}
}

func TestPolicySurvivesReconnect(t *testing.T) {
	allowPort, allowAccepts := startEchoTargetTCP(t, "127.0.0.1")
	denyPort, denyAccepts := startEchoTargetTCP(t, "127.0.0.2")
	allowBind, denyBind := availablePort(), availablePort()
	client := &chclient.Config{
		Remotes: []string{
			"R:" + allowBind + ":127.0.0.1:" + allowPort,
			"R:" + denyBind + ":127.0.0.2:" + denyPort,
		},
		DialAllow: []string{"127.0.0.1"},
		//severed control connections must reconnect instead of giving up
		MinRetryInterval: 200 * time.Millisecond,
		MaxRetryInterval: 200 * time.Millisecond,
		MaxRetryCount:    -1,
	}
	cut, _ := startCutableStack(t, &chserver.Config{Reverse: true}, client)
	//initial session: allowed works, denied refused
	if got, err := tcpRoundTripOnce(t, allowBind, "pre-cut"); err != nil || got != "pre-cut" {
		t.Fatalf("pre-cut allowed round trip failed: %v", err)
	}
	if _, err := tcpRoundTripOnce(t, denyBind, "pre-cut-deny"); err == nil {
		t.Fatal("pre-cut denied round trip should have failed")
	}
	if n := denyAccepts.Load(); n != 0 {
		t.Fatalf("pre-cut: denied target saw %d accepts, want 0", n)
	}
	//sever the control connection; the client must reconnect on its own
	cut()
	waitTCPTunnelUp(t, allowBind, "post-cut", 15*time.Second)
	//after reconnect: allowed still works, denied still refused
	allowBase := allowAccepts.Load()
	if got, err := tcpRoundTripOnce(t, allowBind, "post-reconnect"); err != nil || got != "post-reconnect" {
		t.Fatalf("allowed round trip after reconnect failed: %v", err)
	}
	if n := allowAccepts.Load() - allowBase; n != 1 {
		t.Fatalf("allowed target must see exactly 1 post-reconnect accept, got %d", n)
	}
	if _, err := tcpRoundTripOnce(t, denyBind, "post-reconnect-deny"); err == nil {
		t.Fatal("denied round trip after reconnect should have failed")
	}
	if n := denyAccepts.Load(); n != 0 {
		t.Fatalf("denied target must see zero accepts across the reconnect, got %d", n)
	}
}

// socksExchangeTry is the concurrency-safe sibling of socksEntryRequest: it
// performs one full SOCKS5 exchange and reports every failure as an error
// instead of calling t.Fatal, so it can run on worker goroutines.
func socksExchangeTry(entry string, cmd byte, target string, port int) (net.Conn, byte, error) {
	c, err := net.DialTimeout("tcp", entry, time.Second)
	if err != nil {
		return nil, 0, err
	}
	fail := func(err error) (net.Conn, byte, error) {
		c.Close()
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(c, greeting); err != nil {
		return fail(err)
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		c.Close()
		return nil, 0, errBadReply("greeting reply " + strconv.Itoa(int(greeting[0])) + "/" + strconv.Itoa(int(greeting[1])))
	}
	if err := socksSendRequest(c, cmd, target, port); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return fail(err)
	}
	if head[0] != 0x05 {
		return fail(errBadReply("reply version " + strconv.Itoa(int(head[0]))))
	}
	switch head[3] {
	case 0x01:
		if _, err := io.ReadFull(c, make([]byte, 4+2)); err != nil {
			return fail(err)
		}
	case 0x04:
		if _, err := io.ReadFull(c, make([]byte, 16+2)); err != nil {
			return fail(err)
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
			return fail(err)
		}
	default:
		return fail(errBadReply("reply addr type " + strconv.Itoa(int(head[3]))))
	}
	c.SetDeadline(time.Time{})
	return c, head[1], nil
}

// errBadReply marks a protocol-level SOCKS reply anomaly from socksExchangeTry.
type errBadReply string

func (e errBadReply) Error() string { return string(e) }

func TestPolicyConcurrentRequestsPlanIsolation(t *testing.T) {
	//30 concurrent CONNECTs to an allowed hostname and 20 to a denied one:
	//every request must resolve and plan on its own — no plan may leak
	//across requests, every allowed CONNECT must succeed end to end and
	//every denied CONNECT must answer ruleFailure without the denied
	//target ever accepting anything.
	resolver, records := startTestDNS(t)
	allowPort, allowAccepts := startEchoTargetTCP(t, "127.0.0.1")
	denyPort, denyAccepts := startEchoTargetTCP(t, "127.0.0.2")
	records.set("conc-allow.test", "127.0.0.1")
	records.set("conc-deny.test", "127.0.0.2")
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:            []string{"R:" + socksBind + ":socks"},
			DialAllow:          []string{"127.0.0.1"},
			ResolveDialTargets: resolver.LookupHost,
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind
	const allowWorkers, denyWorkers = 30, 20
	allowNum, _ := strconv.Atoi(allowPort)
	denyNum, _ := strconv.Atoi(denyPort)
	//warm the tunnel up with one allowed CONNECT before counting
	c, rep := socksEntryRequestPoll(t, entry, 0x01, "conc-allow.test", allowNum)
	if rep != 0x00 {
		t.Fatalf("warmup CONNECT REP = 0x%02x, want 0x00", rep)
	}
	socksEchoRoundTrip(t, c, "warmup")
	c.Close()
	allowBase, denyBase := allowAccepts.Load(), denyAccepts.Load()
	var wg sync.WaitGroup
	var allowOK, denyDenied atomic.Int64
	errs := make([]error, allowWorkers+denyWorkers)
	for i := 0; i < allowWorkers+denyWorkers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			denied := i >= allowWorkers
			target, port := "conc-allow.test", allowNum
			if denied {
				target, port = "conc-deny.test", denyNum
			}
			conn, rep, err := socksExchangeTry(entry, 0x01, target, port)
			if err != nil {
				errs[i] = err
				return
			}
			defer conn.Close()
			if denied {
				if rep == 0x02 {
					denyDenied.Add(1)
				} else {
					errs[i] = errBadReply("denied worker got REP " + strconv.Itoa(int(rep)))
				}
				return
			}
			if rep != 0x00 {
				errs[i] = errBadReply("allowed worker got REP " + strconv.Itoa(int(rep)))
				return
			}
			//prove the connection really carries data
			payload := "conc-" + strconv.Itoa(i)
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte(payload)); err != nil {
				errs[i] = err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				errs[i] = err
				return
			}
			if string(got) != payload {
				errs[i] = errBadReply("echo " + string(got) + ", want " + payload)
				return
			}
			allowOK.Add(1)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
	}
	if n := allowOK.Load(); n != allowWorkers {
		t.Fatalf("allowed workers succeeding: %d, want %d", n, allowWorkers)
	}
	if n := denyDenied.Load(); n != denyWorkers {
		t.Fatalf("denied workers refused with ruleFailure: %d, want %d", n, denyWorkers)
	}
	if n := allowAccepts.Load() - allowBase; n != allowWorkers {
		t.Fatalf("allowed target accepts: %d, want %d", n, allowWorkers)
	}
	if n := denyAccepts.Load() - denyBase; n != 0 {
		t.Fatalf("denied target must see zero accepts, got %d", n)
	}
}
