package e2e_test

import (
	"testing"

	chclient "github.com/jpillora/chisel/client"
	chserver "github.com/jpillora/chisel/server"
)

// Upstream-behavior pins when no dial policy is configured (no DialAllow
// entries). The reverse SOCKS CONNECT, reverse UDP and BIND (REP 0x07)
// upstream controls are already pinned by the existing dialpolicy test
// files' disabled-policy tests (TestPolicySOCKSDisabledUpstream,
// TestPolicyDisabledUpstreamBehavior); this file covers the two shapes those
// do not: ASSOCIATE under no policy, and NewClient accepting stdio remotes
// and a --proxy at the library level.

func TestNoPolicySOCKSAssociateRefused(t *testing.T) {
	//the upstream singleton socks server has no ASSOCIATE implementation,
	//so an ASSOCIATE request answers commandNotSupported (0x07) — the
	//control group for the policy-mode refusal (0x02) in
	//TestPolicySOCKSBindAssociateDenied
	socksBind := availablePort()
	tl := testLayout{
		server: &chserver.Config{Reverse: true},
		client: &chclient.Config{
			Remotes: []string{"R:" + socksBind + ":socks"},
		},
	}
	_, _, teardown := tl.setup(t)
	defer teardown()
	_, rep := socksEntryRequestPoll(t, "127.0.0.1:"+socksBind, 0x03, "127.0.0.1", 80)
	if rep != 0x07 {
		t.Fatalf("upstream ASSOCIATE REP = 0x%02x, want 0x07 (commandNotSupported)", rep)
	}
}

func TestNoPolicyNewClientAllowsStdioAndProxy(t *testing.T) {
	//without DialAllow the upstream Config keeps accepting a stdio remote
	//and an outbound proxy — the dial policy is the only thing that
	//rejects them (that rejection is pinned in client_dialpolicy_test.go),
	//so these constructions must simply succeed
	stdio, err := chclient.NewClient(&chclient.Config{
		Server:  "http://127.0.0.1:1",
		Remotes: []string{"stdio:127.0.0.1:22"},
	})
	if err != nil {
		t.Fatalf("NewClient with a stdio remote and no policy must succeed: %v", err)
	}
	if stdio == nil {
		t.Fatal("NewClient returned a nil client without an error")
	}
	proxy, err := chclient.NewClient(&chclient.Config{
		Server:  "http://127.0.0.1:1",
		Remotes: []string{"127.0.0.1:" + availablePort()},
		Proxy:   "http://127.0.0.1:8081",
	})
	if err != nil {
		t.Fatalf("NewClient with --proxy and no policy must succeed: %v", err)
	}
	if proxy == nil {
		t.Fatal("NewClient returned a nil client without an error")
	}
}
