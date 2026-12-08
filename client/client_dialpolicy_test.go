package chclient

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jpillora/chisel/share/settings"
)

// newTestConfig builds a minimal Config with the given remotes. It accepts any
// remote shape: policy tests deliberately feed non-reverse and stdio fixtures
// through it to exercise the rejection paths.
func newTestConfig(remotes ...string) *Config {
	return &Config{
		KeepAlive:        time.Second,
		MaxRetryInterval: time.Second,
		Server:           "127.0.0.1:8080",
		Remotes:          remotes,
	}
}

func TestNewClientPolicyConstraints(t *testing.T) {
	//non-reverse remote rejected (dial policy requires reverse-only remotes)
	//note: upstream NewClient probes non-reverse remotes with a real listen
	//(Remote.CanListen) before the policy constraint fires, hence the high port
	config := newTestConfig("39481:127.0.0.1:39481")
	config.DialAllow = []string{"loopback"}
	_, err := NewClient(config)
	if err == nil {
		t.Fatal("non-reverse remote accepted with dial policy enabled")
	}
	if !strings.Contains(err.Error(), "reverse") {
		t.Fatalf("expected reverse constraint error, got: %v", err)
	}

	//stdio remote rejected
	config = newTestConfig("stdio:127.0.0.1:22")
	config.DialAllow = []string{"loopback"}
	_, err = NewClient(config)
	if err == nil {
		t.Fatal("stdio remote accepted with dial policy enabled")
	}
	if !strings.Contains(err.Error(), "stdio") {
		t.Fatalf("expected stdio constraint error, got: %v", err)
	}

	//proxy rejected before the proxy URL is parsed: the URL is deliberately
	//unparseable, so the error must name the policy constraint — a parse
	//failure here would mean the raw URL was echoed into the error/log first
	config = newTestConfig("R:1080:socks")
	config.DialAllow = []string{"loopback"}
	config.Proxy = "http://["
	_, err = NewClient(config)
	if err == nil {
		t.Fatal("proxy accepted with dial policy enabled")
	}
	if !strings.Contains(err.Error(), "cannot be used with --proxy") {
		t.Fatalf("expected proxy constraint error, got: %v", err)
	}
	if strings.Contains(err.Error(), "Invalid proxy URL") {
		t.Fatalf("proxy URL was parsed before the dial-policy constraint fired, got: %v", err)
	}

	//all-reverse remotes accepted, policy built and wired into the tunnel
	config = newTestConfig("R:1080:socks", "R:2222:localhost:22")
	config.DialAllow = []string{"loopback"}
	c, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if c.tunnel == nil {
		t.Fatal("tunnel not built")
	}
	if c.tunnel.DialPolicy == nil {
		t.Fatal("tunnel.DialPolicy is nil with dial policy enabled")
	}
	if !c.tunnel.DialPolicy.Enabled() {
		t.Fatal("tunnel.DialPolicy reports disabled despite DialAllow entries")
	}
}

func TestNewClientNoPolicy(t *testing.T) {
	//no DialAllow: upstream behavior unchanged, tunnel has no policy
	config := newTestConfig("39481:127.0.0.1:39481")
	c, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if c.tunnel == nil {
		t.Fatal("tunnel not built")
	}
	if c.tunnel.DialPolicy != nil {
		t.Fatal("tunnel.DialPolicy set without DialAllow entries")
	}
}

func TestNewClientInvalidEntry(t *testing.T) {
	//fail-closed at startup: an invalid entry must abort NewClient
	config := newTestConfig("R:2222:localhost:22")
	config.DialAllow = []string{"nonsense"}
	_, err := NewClient(config)
	if err == nil {
		t.Fatal("invalid dial-allow entry accepted at startup")
	}
	//the invalid entry itself must be echoed back (NewClient passes
	//dialpolicy.New's error through untouched), so operators see which
	//entry was rejected
	if !strings.Contains(err.Error(), "nonsense") {
		t.Fatalf("error does not name the invalid entry, got: %v", err)
	}
}

// The policy must never reach the wire config sent to the server:
// settings.Config structurally carries only Version and Remotes, and the
// encoded form contains no dial-policy data.
func TestNewClientPolicyNotInWireConfig(t *testing.T) {
	ty := reflect.TypeOf(settings.Config{})
	if ty.NumField() != 2 {
		t.Fatalf("settings.Config has %d fields, want exactly 2", ty.NumField())
	}
	if got := ty.Field(0).Name; got != "Version" {
		t.Fatalf("settings.Config field 0 is %q, want Version", got)
	}
	if got := ty.Field(1).Name; got != "Remotes" {
		t.Fatalf("settings.Config field 1 is %q, want Remotes", got)
	}
	config := newTestConfig("R:1080:socks")
	config.DialAllow = []string{"loopback", "10.0.0.0/24"}
	c, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if c.computed.Version == "" || len(c.computed.Remotes) != 1 {
		t.Fatalf("computed config not populated: %+v", c.computed)
	}
	wire := string(settings.EncodeConfig(c.computed))
	if strings.Contains(strings.ToLower(wire), "dial") {
		t.Fatalf("wire config leaks dial policy data: %s", wire)
	}
}
