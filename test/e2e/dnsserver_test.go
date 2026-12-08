package e2e_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Minimal UDP DNS server for the dial-policy rebinding tests. It speaks real
// DNS over UDP (parsed with dnsmessage) and is driven by a mutable answer
// table: the rebinding cases change a name's answers mid-test, and every
// policy request re-resolves through a real net.Resolver pointed at this
// server — no fakes anywhere on the resolution path.

// dnsRecords is the answer table behind the test DNS server. Safe for
// concurrent use: the server goroutine reads it on every query while the
// test goroutine replaces entries mid-flight to simulate rebinding.
type dnsRecords struct {
	mu      sync.Mutex
	entries map[string][]netip.Addr
}

func newDNSRecords() *dnsRecords {
	return &dnsRecords{entries: map[string][]netip.Addr{}}
}

// dnsName normalizes a name for table lookups: DNS names are
// case-insensitive and the wire format carries a trailing dot.
func dnsName(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// set replaces the answer list for name (with or without a trailing dot).
// Calling set again for the same name is the rebinding primitive for the
// tests below. Entries must be valid IP literals; anything else is a bug in
// the test itself, so it panics with the offending value rather than
// answering with a broken record.
func (r *dnsRecords) set(name string, ips ...string) {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			panic("test DNS record must be a valid IP literal, got " + ip)
		}
		addrs = append(addrs, a.Unmap())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[dnsName(name)] = addrs
}

func (r *dnsRecords) lookup(name string) ([]netip.Addr, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	addrs, ok := r.entries[dnsName(name)]
	return addrs, ok
}

// startTestDNS runs the minimal DNS server on a random loopback UDP port and
// returns a Go resolver pointed at it plus its answer table. Configured
// names answer with A/AAAA records matching their current entry (an entry
// with no matching record type answers NOERROR with zero records, which
// LookupHost reports as no-such-host); unconfigured names answer SERVFAIL.
// The name is deliberately under any real zone and the Dial override pins
// every query to this server, so the tests never touch an outside resolver.
func startTestDNS(t *testing.T) (*net.Resolver, *dnsRecords) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	records := newDNSRecords()
	go serveDNSQueries(conn, records)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, conn.LocalAddr().String())
		},
	}
	return resolver, records
}

// serveDNSQueries answers one datagram at a time until the socket closes.
// Malformed datagrams are dropped: only this test's own resolver talks to
// the socket, so a parse failure can only be a transport artifact.
func serveDNSQueries(conn *net.UDPConn, records *dnsRecords) {
	buf := make([]byte, 512)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(buf[:n]); err != nil {
			continue
		}
		out, err := dnsResponse(&query, records).Pack()
		if err != nil {
			continue
		}
		conn.WriteToUDP(out, src)
	}
}

// dnsResponse builds the reply for one query. Only the first question is
// answered — the Go resolver sends exactly one question per datagram.
func dnsResponse(query *dnsmessage.Message, records *dnsRecords) *dnsmessage.Message {
	resp := &dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 query.ID,
			Response:           true,
			Authoritative:      true,
			RecursionAvailable: true,
		},
		Questions: query.Questions,
	}
	if len(query.Questions) == 0 {
		resp.Header.RCode = dnsmessage.RCodeNameError
		return resp
	}
	q := query.Questions[0]
	addrs, ok := records.lookup(q.Name.String())
	if !ok {
		resp.Header.RCode = dnsmessage.RCodeServerFailure
		return resp
	}
	for _, a := range addrs {
		switch {
		case q.Type == dnsmessage.TypeA && a.Is4():
			resp.Answers = append(resp.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.AResource{A: a.As4()},
			})
		case q.Type == dnsmessage.TypeAAAA && a.Is6() && !a.Is4In6():
			resp.Answers = append(resp.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeAAAA,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.AAAAResource{AAAA: a.As16()},
			})
		}
	}
	return resp
}
