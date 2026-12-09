//go:build live

package interop

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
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

// TestDNSClientLive runs a DNSClient with every strategy against the
// resolvers in GLAMOUR_DNS_RESOLVERS (comma-separated host:port), or
// 8.8.8.8 and 1.1.1.1, which are for tests only: in a censored country
// they must be assumed blocked, so run it there with that locale's
// resolvers. It reports which strategy each resolver ended up on.
func TestDNSClientLive(t *testing.T) {
	list := os.Getenv("GLAMOUR_DNS_RESOLVERS")
	if list == "" {
		list = "8.8.8.8:53,1.1.1.1:53"
	}
	var resolvers []netip.AddrPort
	for _, r := range strings.Split(list, ",") {
		a, err := netip.ParseAddrPort(strings.TrimSpace(r))
		if err != nil {
			t.Fatalf("GLAMOUR_DNS_RESOLVERS: %v", err)
		}
		resolvers = append(resolvers, a)
	}
	var strategies []*glamour.Program
	for _, s := range dnsStrategies {
		p, err := glamour.CompileJSON([]byte(`{"shaping":1,"rules":[{"on":{"unit":"dns.query","dir":"out"},"do":[`+s.steps+`]}]}`), glamour.CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		strategies = append(strategies, p)
	}
	for _, r := range resolvers {
		c, err := glamour.NewDNSClient(glamour.DNSClientConfig{Resolvers: []netip.AddrPort{r}, Strategies: strategies, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		raw, _ := q.Pack()
		resp, err := c.Exchange(context.Background(), raw)
		if err != nil {
			t.Errorf("%s: %v", r, err)
			continue
		}
		t.Logf("%s: answered %v", r, glamour.DNSAnswerA(resp))
	}
}
