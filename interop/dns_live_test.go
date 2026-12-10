//go:build live

package interop

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
// resolvers. It reports each resolver's answer.
func TestDNSClientLive(t *testing.T) {
	resolvers := liveResolvers(t)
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

// liveResolvers is GLAMOUR_DNS_RESOLVERS (comma-separated host:port), or
// 8.8.8.8 and 1.1.1.1, which are for tests only.
func liveResolvers(t *testing.T) []netip.AddrPort {
	t.Helper()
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
	return resolvers
}

// TestDNSProbeLive probes every strategy, and unshaped, at the resolvers
// in GLAMOUR_DNS_RESOLVERS for the names in GLAMOUR_DNS_NAMES (default
// example.com and wikipedia.org), judged against DoH at GLAMOUR_DOH
// (default Quad9) through GLAMOUR_DOH_PROXY if set, and logs the profile
// select makes. In-country, set all four.
func TestDNSProbeLive(t *testing.T) {
	names := strings.Split(os.Getenv("GLAMOUR_DNS_NAMES"), ",")
	if names[0] == "" {
		names = []string{"example.com", "wikipedia.org"}
	}
	doh := os.Getenv("GLAMOUR_DOH")
	if doh == "" {
		doh = "https://dns.quad9.net/dns-query"
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if p := os.Getenv("GLAMOUR_DOH_PROXY"); p != "" {
		u, err := url.Parse(p)
		if err != nil {
			t.Fatal(err)
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(u)}
	}
	var strategies []json.RawMessage
	for _, s := range dnsStrategies {
		strategies = append(strategies, json.RawMessage(`{"shaping":1,"rules":[{"on":{"unit":"dns.query","dir":"out"},"do":[`+s.steps+`]}]}`))
	}
	strategies = append(strategies, json.RawMessage("null"))
	// TLS checks only through the proxy: in-country, a direct one can't
	// tell a blocked server from a forged address.
	var tlsCheck func(context.Context, netip.Addr, string) glamour.DNSTLSResult
	if os.Getenv("GLAMOUR_DOH_PROXY") != "" {
		tlsCheck = glamour.DNSTLSCheck(client, 10*time.Second)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rep, err := glamour.ProbeDNS(ctx, glamour.DNSProbeConfig{
		Resolvers: liveResolvers(t), Strategies: strategies, Names: names,
		Trusted: &glamour.DoHResolver{URL: doh, Client: client}, TLSCheck: tlsCheck,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range rep.Names {
		t.Logf("trusted %s: %v AS%v %s", n.Name, n.Addrs, n.ASNs, n.Error)
		if n.Error == "" && len(n.Addrs) > 0 && len(n.ASNs) == 0 {
			// The lookup failed upstream (Quad9 SERVFAILs Team Cymru at
			// times): its addresses go unverified, not judged.
			t.Logf("%s: no AS from Team Cymru this run", n.Name)
		}
	}
	for _, r := range rep.Results {
		t.Logf("%-16s strategy %2d %-14s %s", rep.Resolvers[r.Resolver], r.Strategy, rep.Names[r.Name].Name, r.Verdict)
	}
	for _, s := range rep.Suspects {
		t.Logf("suspect %s for %v", s.Addr, s.Names)
	}
	p, err := glamour.SelectDNSProfile(rep, glamour.DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	t.Logf("profile: %s", b)
}
