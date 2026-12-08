package e2e_test

import (
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	chclient "github.com/jpillora/chisel/client"
	chserver "github.com/jpillora/chisel/server"
)

// Dial policy wiring for the reverse SOCKS path: with the policy enabled,
// each socks channel is served by a per-channel policy server — CONNECT to
// a whitelisted target connects (multi-candidate retry included at the
// policy layer), CONNECT to any other target gets SOCKS REP 0x02
// (ruleFailure) with zero bytes ever reaching the target, and BIND /
// ASSOCIATE are refused the same way. With the policy disabled the
// upstream singleton serves the channel unchanged (CONNECT succeeds to a
// live target regardless of whitelist; BIND/ASSOCIATE hit the upstream
// TODO and answer 0x07 commandNotSupported) — that contrast is the
// control group proving the denials above come from the policy.

// socksGreeting performs the no-auth SOCKS5 greeting on c.
func socksGreeting(t *testing.T, c net.Conn) error {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("unexpected greeting reply %v, want [5 0]", rep)
	}
	return nil
}

// socksRequestBytes encodes a SOCKS5 request: IP literal targets use
// ATYP 0x01 (v4) / 0x04 (v6), anything else is sent as FQDN (ATYP 0x03).
func socksRequestBytes(cmd byte, target string, port int) []byte {
	b := []byte{0x05, cmd, 0x00}
	if a, err := netip.ParseAddr(target); err == nil {
		if a.Is4() {
			b = append(b, 0x01)
			b4 := a.As4()
			b = append(b, b4[:]...)
		} else {
			b = append(b, 0x04)
			b16 := a.As16()
			b = append(b, b16[:]...)
		}
	} else {
		b = append(b, 0x03, byte(len(target)))
		b = append(b, target...)
	}
	return append(b, byte(port>>8), byte(port&0xff))
}

// socksSendRequest writes the request bytes to c.
func socksSendRequest(c net.Conn, cmd byte, target string, port int) error {
	_, err := c.Write(socksRequestBytes(cmd, target, port))
	return err
}

// socksReplyCode reads a complete SOCKS5 reply (4-byte head plus the
// address and port selected by the reply's ATYP) and returns the REP code.
func socksReplyCode(t *testing.T, c net.Conn) (byte, error) {
	t.Helper()
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return 0, err
	}
	if head[0] != 0x05 {
		t.Fatalf("reply version %d, want 5", head[0])
	}
	switch head[3] {
	case 0x01:
		io.ReadFull(c, make([]byte, 4+2))
	case 0x04:
		io.ReadFull(c, make([]byte, 16+2))
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return 0, err
		}
		io.ReadFull(c, make([]byte, int(l[0])+2))
	default:
		t.Fatalf("reply addr type %d, want 1/3/4", head[3])
	}
	return head[1], nil
}

// socksEntryRequest performs a full SOCKS5 exchange against the local
// socks entry point: dial, greeting, request, reply. It returns the
// connection (live and proxied on REP 0x00) and the REP code, or an
// error for any transport-level failure (used for polling while the
// reverse remote binds).
func socksEntryRequest(t *testing.T, entry string, cmd byte, target string, port int) (net.Conn, byte, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", entry, time.Second)
	if err != nil {
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := socksGreeting(t, c); err != nil {
		c.Close()
		return nil, 0, err
	}
	if err := socksSendRequest(c, cmd, target, port); err != nil {
		c.Close()
		return nil, 0, err
	}
	rep, err := socksReplyCode(t, c)
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	c.SetDeadline(time.Time{})
	return c, rep, nil
}

// socksEntryRequestPoll retries the exchange until the tunnel comes up
// (the reverse socks entry binds only after the handshake) or the
// deadline passes; it fails the test if no clean exchange ever happens.
func socksEntryRequestPoll(t *testing.T, entry string, cmd byte, target string, port int) (net.Conn, byte) {
	t.Helper()
	var lastErr error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, rep, err := socksEntryRequest(t, entry, cmd, target, port)
		if err == nil {
			return c, rep
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("socks exchange to %s:%d never completed: %v", target, port, lastErr)
	return nil, 0
}

// socksEchoRoundTrip sends payload through an established proxy
// connection and waits for the exact echo.
func socksEchoRoundTrip(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write through proxy: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read through proxy: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo %q, want %q", got, payload)
	}
}

func TestPolicySOCKSConnectAllowAndDeny(t *testing.T) {
	allowPort, allowAccepts := startEchoTargetTCP(t, "127.0.0.1")
	denyPort, denyAccepts := startEchoTargetTCP(t, "127.0.0.2")
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + socksBind + ":socks"},
			DialAllow: []string{"127.0.0.1"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind

	//allow: CONNECT reaches the whitelisted target and data flows
	allowNum, _ := strconv.Atoi(allowPort)
	c, rep := socksEntryRequestPoll(t, entry, 0x01, "127.0.0.1", allowNum)
	if rep != 0x00 {
		t.Fatalf("allowed CONNECT REP = 0x%02x, want 0x00", rep)
	}
	socksEchoRoundTrip(t, c, "socks-allow-echo")
	c.Close()
	if n := allowAccepts.Load(); n != 1 {
		t.Fatalf("expected exactly 1 target accept, got %d", n)
	}

	//deny: a non-whitelisted live target answers ruleFailure, and the
	//target sees zero connections (the target listener is up on its
	//own, so the deny can only come from the policy)
	denyNum, _ := strconv.Atoi(denyPort)
	c2, rep2 := socksEntryRequestPoll(t, entry, 0x01, "127.0.0.2", denyNum)
	if rep2 != 0x02 {
		t.Fatalf("denied CONNECT REP = 0x%02x, want 0x02 (ruleFailure)", rep2)
	}
	c2.Close()
	if n := denyAccepts.Load(); n != 0 {
		t.Fatalf("denied target must see zero accepts, got %d", n)
	}

	//a deny is per-request, not per-session: allowed traffic still flows
	c3, rep3 := socksEntryRequestPoll(t, entry, 0x01, "127.0.0.1", allowNum)
	if rep3 != 0x00 {
		t.Fatalf("allowed CONNECT after a deny REP = 0x%02x, want 0x00", rep3)
	}
	socksEchoRoundTrip(t, c3, "socks-after-deny")
	c3.Close()
}

func TestPolicySOCKSBindAssociateDenied(t *testing.T) {
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes:   []string{"R:" + socksBind + ":socks"},
			DialAllow: []string{"127.0.0.1"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind
	for _, tc := range []struct {
		cmd  byte
		name string
	}{{0x02, "BIND"}, {0x03, "ASSOCIATE"}} {
		_, rep := socksEntryRequestPoll(t, entry, tc.cmd, "127.0.0.1", 80)
		if rep != 0x02 {
			t.Fatalf("%s under policy REP = 0x%02x, want 0x02 (ruleFailure)", tc.name, rep)
		}
	}
}

func TestPolicySOCKSDisabledUpstream(t *testing.T) {
	//control group: no DialAllow — the upstream singleton serves socks
	//channels, so a live target connects regardless of any whitelist,
	//and BIND hits the upstream TODO and answers commandNotSupported
	targetPort, accepts := startEchoTargetTCP(t, "127.0.0.2")
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{"R:" + socksBind + ":socks"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	entry := "127.0.0.1:" + socksBind
	targetNum, _ := strconv.Atoi(targetPort)

	c, rep := socksEntryRequestPoll(t, entry, 0x01, "127.0.0.2", targetNum)
	if rep != 0x00 {
		t.Fatalf("upstream CONNECT to live target REP = 0x%02x, want 0x00", rep)
	}
	socksEchoRoundTrip(t, c, "socks-upstream-echo")
	c.Close()
	if n := accepts.Load(); n != 1 {
		t.Fatalf("expected exactly 1 target accept, got %d", n)
	}

	_, repBind := socksEntryRequestPoll(t, entry, 0x02, "127.0.0.2", targetNum)
	if repBind != 0x07 {
		t.Fatalf("upstream BIND REP = 0x%02x, want 0x07 (commandNotSupported)", repBind)
	}
}
