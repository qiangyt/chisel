package e2e_test

import (
	"net"
	"testing"
)

// TestAvailablePortUsableUnderChurn pins the allocator contract: every
// returned port must accept an immediate wildcard bind even while the
// process is churning loopback connections. The CI failure mode this
// guards against was a port stolen by a leftover connection between
// allocation and use ("Client cannot listen on ..."), which failed a
// real release run. availablePort probes each candidate with the exact
// wildcard shape CanListen and the tunnel listeners use; this test is
// probabilistic under the old close-and-return implementation but
// deterministic for the contract itself.
func TestAvailablePortUsableUnderChurn(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = net.Dial("tcp", c.LocalAddr().String()); c.Close() }()
		}
	}()
	held := make([]net.Conn, 0, 40)
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for round := 0; round < 30; round++ {
		port := availablePort()
		probe, err := net.Listen("tcp", "0.0.0.0:"+port)
		if err != nil {
			t.Fatalf("round %d: allocated port %s is not wildcard-bindable: %v", round, port, err)
		}
		probe.Close()
		//churn: hold a few live loopback connections so the kernel keeps
		//handing out ephemeral ports that collide with future allocations
		if c, err := net.Dial("tcp", echo.Addr().String()); err == nil {
			held = append(held, c)
		}
	}
	if len(held) == 0 {
		t.Log("no churn connections established; test ran without pressure")
	}
}
