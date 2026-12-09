//go:build live

package interop

import (
	"net"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/miekg/dns"
)

// TestDNSStrategiesLive sends every strategy's shaped query for example.com
// to public resolvers and reports which answer it with an A record: what
// the evolved programs rely on, outside any censor. It fails only when an
// unshaped query or 0x20 case doesn't resolve. Run with -tags live.
func TestDNSStrategiesLive(t *testing.T) {
	resolvers := []string{"8.8.8.8:53", "1.1.1.1:53"}
	ask := func(server string, shaped, raw []byte) string {
		c, err := net.Dial("udp", server)
		if err != nil {
			return "dial: " + err.Error()
		}
		defer c.Close()
		c.Write(shaped)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1500)
		n, err := c.Read(buf)
		if err != nil {
			return "no answer"
		}
		if !glamour.DNSResponseMatches(raw, buf[:n]) {
			return "unmatched response"
		}
		m := new(dns.Msg)
		if err := m.Unpack(buf[:n]); err != nil {
			return "unparseable response"
		}
		for _, rr := range m.Answer {
			if _, ok := rr.(*dns.A); ok {
				return "answered"
			}
		}
		return dns.RcodeToString[m.Rcode]
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range resolvers {
		if got := ask(r, raw, raw); got != "answered" {
			t.Fatalf("%s: an unshaped query: %s", r, got)
		}
	}
	for _, s := range dnsStrategies {
		sh := dnsShaper(t, s.steps)
		for _, r := range resolvers {
			got := ask(r, sh.Shape(raw), raw)
			t.Logf("%-26s %-12s %s", s.name, r, got)
			if s.name == "case randomization" && got != "answered" {
				t.Errorf("%s: 0x20 case didn't resolve: %s", r, got)
			}
		}
	}
}
