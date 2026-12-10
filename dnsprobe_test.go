package glamour

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeTrusted answers from maps: names to addresses (none: NXDOMAIN),
// addresses to ASes.
type fakeTrusted struct {
	names map[string][]string
	asns  map[string][]uint32
	fail  map[string]bool
	// asnFail lists addresses whose AS lookup fails.
	asnFail map[string]bool
}

func (f *fakeTrusted) Lookup(_ context.Context, name string, _ uint16) (DNSTrustedAnswer, error) {
	if f.fail[name] {
		return DNSTrustedAnswer{}, errors.New("trusted path down")
	}
	addrs, ok := f.names[name]
	if !ok {
		return DNSTrustedAnswer{Rcode: 3}, nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	return DNSTrustedAnswer{Addrs: out}, nil
}

func (f *fakeTrusted) ASNs(_ context.Context, a netip.Addr) ([]uint32, error) {
	if f.asnFail[a.String()] {
		return nil, errors.New("cymru down")
	}
	return f.asns[a.String()], nil
}

func rawSpecs(t *testing.T, steps ...string) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	for _, s := range steps {
		if s == "" {
			out = append(out, json.RawMessage("null"))
			continue
		}
		out = append(out, json.RawMessage(dnsSpec(s)))
	}
	return out
}

func TestProbeDNS(t *testing.T) {
	ok, inject, silent, dropmulti := newFakeResolver(t), newFakeResolver(t, "inject"), newFakeResolver(t, "silent"), newFakeResolver(t, "dropmulti")
	cfg := DNSProbeConfig{
		Country:    "XX",
		Resolvers:  []netip.AddrPort{ok.addr(), inject.addr(), silent.addr(), dropmulti.addr()},
		Strategies: rawSpecs(t, caseQ, multiQ, ""),
		Names:      []string{"a.example", "b.example"},
		Trusted:    &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.1"}}},
		TLSCheck:   func(context.Context, netip.Addr, string) DNSTLSResult { return DNSTLSInvalid },
		Wait:       300 * time.Millisecond,
		Seed:       &[32]byte{},
	}
	rep, err := ProbeDNS(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Country != "XX" || rep.WaitMS != 300 || len(rep.Resolvers) != 4 || len(rep.Names) != 2 || len(rep.Results) != 4*3*2 {
		t.Fatalf("report shape: %+v", rep)
	}
	got := map[[3]int]DNSProbeResult{}
	for _, r := range rep.Results {
		got[[3]int{r.Resolver, r.Strategy, r.Name}] = r
	}
	for ni := range 2 {
		for si := range 3 {
			if si == 1 { // the fake, like 8.8.8.8, refuses two questions with FORMERR
				for ri := range 2 {
					if v := got[[3]int{ri, si, ni}]; v.Verdict != "error" || v.Responses[0].Rcode != 1 {
						t.Errorf("multi-question at %d: %+v", ri, v)
					}
				}
			} else {
				if v := got[[3]int{0, si, ni}]; v.Verdict != "honest" || v.Injected {
					t.Errorf("ok resolver, strategy %d name %d: %+v", si, ni, v)
				}
				if v := got[[3]int{1, si, ni}]; v.Verdict != "honest" || !v.Injected || len(v.Responses) != 2 || v.Responses[0].Verdict != "poisoned" {
					t.Errorf("injecting resolver, strategy %d name %d: %+v", si, ni, v)
				}
			}
			if v := got[[3]int{2, si, ni}]; v.Verdict != "silent" {
				t.Errorf("silent resolver: %+v", v)
			}
		}
		if v := got[[3]int{3, 1, ni}]; v.Verdict != "silent" {
			t.Errorf("multi-question at the dropping resolver: %+v", v)
		}
		if v := got[[3]int{3, 0, ni}]; v.Verdict != "honest" {
			t.Errorf("case at the dropping resolver: %+v", v)
		}
	}
	if len(rep.Suspects) != 1 || rep.Suspects[0].Addr != "10.0.0.1" || len(rep.Suspects[0].Names) != 2 ||
		rep.Suspects[0].InTrusted || rep.Suspects[0].TLSValid == nil || *rep.Suspects[0].TLSValid {
		t.Fatalf("suspects %+v", rep.Suspects)
	}
	// The report survives JSON, and select makes a profile of it.
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back DNSProbeReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	p, err := SelectDNSProfile(&back, DNSSelectOptions{}) // the default: an attempt as long as the probe listened
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Resolvers) != 3 || p.Resolvers[2] != dropmulti.addr().String() {
		t.Errorf("resolvers %v", p.Resolvers)
	}
	if len(p.Strategies) != 2 || string(p.Strategies[0]) != dnsSpec(caseQ) || string(p.Strategies[1]) != "null" {
		t.Errorf("strategies %s", p.Strategies)
	}
	if len(p.Reject) != 1 || p.Reject[0] != "10.0.0.1/32" {
		t.Errorf("reject %v", p.Reject)
	}
	if p.Country != "XX" {
		t.Errorf("country %q", p.Country)
	}
}

func TestProbeDNSConfig(t *testing.T) {
	f := newFakeResolver(t)
	base := DNSProbeConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"}, Trusted: &fakeTrusted{}}
	for want, mod := range map[string]func(*DNSProbeConfig){
		"are all needed":     func(c *DNSProbeConfig) { c.Names = nil },
		"no trusted path":    func(c *DNSProbeConfig) { c.Trusted = nil },
		"no dns.query rules": func(c *DNSProbeConfig) { c.Strategies = []json.RawMessage{json.RawMessage(`{"shaping":1}`)} },
		"strategy 0":         func(c *DNSProbeConfig) { c.Strategies = []json.RawMessage{json.RawMessage(`{"shaping":99}`)} },
	} {
		c := base
		mod(&c)
		if _, err := ProbeDNS(context.Background(), c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := ProbeDNS(ctx, base)
	if !errors.Is(err, context.Canceled) || rep == nil || !rep.Incomplete || rep.Results[0].Verdict != "skipped" {
		t.Errorf("cancelled: %+v %v", rep, err)
	}
	if _, err := SelectDNSProfile(rep, DNSSelectOptions{}); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("select took an incomplete report: %v", err)
	}
}

func TestProbeJudge(t *testing.T) {
	tr := &fakeTrusted{
		asns:    map[string][]uint32{"192.0.2.1": {64500}, "198.51.100.7": {64500}, "198.51.100.8": {64500}, "203.0.113.9": {64999}, "203.0.113.50": {64999}, "203.0.113.61": {64999}},
		asnFail: map[string]bool{"203.0.113.77": true},
	}
	tlsAnswers := map[string]DNSTLSResult{"203.0.113.50": DNSTLSValid, "198.51.100.8": DNSTLSInvalid}
	checks := 0
	j := newProbeJudge(tr, func(_ context.Context, a netip.Addr, _ string) DNSTLSResult {
		checks++
		return tlsAnswers[a.String()]
	})
	ctx := context.Background()
	has := j.trustedFor(ctx, DNSTrustedAnswer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	nx := j.trustedFor(ctx, DNSTrustedAnswer{Rcode: 3})
	tc := answer(0, "203.0.113.9")
	tc[2] |= 0x02
	for _, c := range []struct {
		msg  []byte
		t    *probeTrusted
		want string
	}{
		{answer(0, "192.0.2.1"), has, "honest"},
		{answer(0, "192.0.2.77"), has, "honest"},       // the same /24
		{answer(0, "198.51.100.7"), has, "unverified"}, // the same AS only: a forgery can be too
		{answer(0, "198.51.100.8"), has, "poisoned"},   // the same AS, but no certificate for the name
		{answer(0, "203.0.113.50"), has, "honest"},     // another AS, but it serves the name
		{answer(0, "203.0.113.9"), has, "poisoned"},
		{answer(0, "203.0.113.77"), has, "unverified"}, // its AS unknown
		{answer(0, "203.0.113.9", "192.0.2.1"), has, "honest"},
		{answer(0, "::ffff:192.0.2.1"), has, "honest"},
		{answer(0), has, "empty"},
		{answer(3), has, "empty"}, // a forged NXDOMAIN
		{answer(3), nx, "honest"},
		{answer(0), nx, "empty"}, // no data, for a name that doesn't exist
		{answer(0, "192.0.2.1"), nx, "poisoned"},
		{answer(3, "192.0.2.1"), has, "empty"},       // an NXDOMAIN carrying the trusted address: a stub reads not-found
		{answer(3, "192.0.2.1"), nx, "honest"},       // NXDOMAIN where the name doesn't exist, addresses aside
		{answer(3, "203.0.113.61"), has, "poisoned"}, // a forged NXDOMAIN carrying an injector's address
		{answer(3, "203.0.113.62"), nx, "honest"},    // NXDOMAIN for no name, its address still evidence
		{answer(2), has, "error"},
		{answer(0, "192.0.2.1"), nil, "unjudged"},
		{tc, has, "unjudged"},
	} {
		if got := j.judge(ctx, probeResp{msg: c.msg}, c.t, "a.example"); got.Verdict != c.want {
			t.Errorf("%v (rcode %d): got %s, want %s", DNSAnswerAddrs(c.msg), c.msg[3]&0x0f, got.Verdict, c.want)
		}
	}
	for _, a := range []string{"198.51.100.8", "203.0.113.9", "192.0.2.1", "203.0.113.61", "203.0.113.62"} {
		if !j.poisoned[netip.MustParseAddr(a)]["a.example"] {
			t.Errorf("%s not recorded as poisoned: %v", a, j.poisoned)
		}
	}
	// Every check is made once a probe, an unknown one too: an address
	// that drops port 443 isn't waited on again.
	before := checks
	j.judge(ctx, probeResp{msg: answer(0, "203.0.113.50")}, has, "a.example")
	j.judge(ctx, probeResp{msg: answer(0, "203.0.113.9")}, has, "a.example")
	if checks != before {
		t.Errorf("checks %d, then %d", before, checks)
	}
	// A failed AS lookup isn't cached either.
	tr.asnFail = nil
	tr.asns["203.0.113.77"] = []uint32{64999}
	if got := j.judge(ctx, probeResp{msg: answer(0, "203.0.113.77")}, has, "a.example"); got.Verdict != "poisoned" {
		t.Errorf("after the AS lookup recovered: %s", got.Verdict)
	}
}

// A failed trusted lookup leaves its name's answers unjudged, not
// poisoned, and a name with no honest answer anywhere is no reason to
// drop the rest.
func TestProbeDNSUnjudged(t *testing.T) {
	f := newFakeResolver(t)
	rep, err := ProbeDNS(context.Background(), DNSProbeConfig{
		Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example", "down.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}}, fail: map[string]bool{"down.example": true}},
		Wait:    200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Names[1].Error == "" || rep.Results[1].Verdict != "unjudged" || len(rep.Suspects) != 0 {
		t.Fatalf("%+v %+v", rep.Names[1], rep.Results[1])
	}
	if p, err := SelectDNSProfile(rep, DNSSelectOptions{}); err != nil || len(p.Resolvers) != 1 {
		t.Fatalf("%v %v", p, err)
	}
}

func TestSelectDNSProfile(t *testing.T) {
	yes, no := true, false
	r := &DNSProbeReport{
		Country:    "XX",
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53", "192.0.2.12:53", "192.0.2.13:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":4}}`, "", multiQ, `{"pad":{"trail":8}}`, `{"pad":{"trail":2}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}},
		Suspects: []DNSProbeSuspect{
			{Addr: "203.0.113.1", Names: []string{"a", "b"}, TLSValid: &no},
			{Addr: "203.0.113.2", Names: []string{"a"}, TLSValid: &no},                       // one name
			{Addr: "203.0.113.3", Names: []string{"a", "b"}, InTrusted: true, TLSValid: &no}, // trusted
			{Addr: "203.0.113.4", Names: []string{"a", "b"}, TLSValid: &yes},                 // valid TLS
			{Addr: "203.0.113.5", Names: []string{"a", "b"}},                                 // unchecked
			{Addr: "2001:db8::66", Names: []string{"a", "c"}, TLSValid: &no},
		},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	r.Results = []DNSProbeResult{
		// Resolver 1 answers every name: pad for a and b, multiQ for c.
		h(1, 1, 0), h(1, 1, 1), h(1, 3, 2),
		// Resolver 0 answers two: case for a, pad for b; unshaped for a.
		h(0, 0, 0), h(0, 1, 1), h(0, 2, 0),
		// Resolver 3 answers one, by case and by both other pads; pad 2
		// also at resolver 1.
		h(3, 0, 2), h(3, 4, 2), h(3, 5, 2), h(1, 5, 0),
		// Resolver 2 answers nothing honestly.
		{Resolver: 2, Strategy: 0, Name: 0, Verdict: "poisoned"},
		// Out of range: ignored.
		h(9, 0, 0), h(0, 9, 0), h(0, 0, 9),
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.11:53 192.0.2.10:53 192.0.2.13:53" {
		t.Errorf("resolvers %v", p.Resolvers)
	}
	// Ranked by honest pairs at the kept resolvers: pad 4 (3), case and
	// pad 2 (2 each, in order), multiQ and pad 8 (1 each); unshaped last.
	var got []string
	for _, s := range p.Strategies {
		got = append(got, string(s))
	}
	want := []string{dnsSpec(`{"pad":{"trail":4}}`), dnsSpec(caseQ), dnsSpec(`{"pad":{"trail":2}}`), dnsSpec(multiQ), dnsSpec(`{"pad":{"trail":8}}`), "null"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("strategies\n got %v\nwant %v", got, want)
	}
	if strings.Join(p.Reject, " ") != "203.0.113.1/32 2001:db8::66/128" {
		t.Errorf("reject %v", p.Reject)
	}
	if p, err := SelectDNSProfile(r, DNSSelectOptions{MaxResolvers: 1}); err != nil || len(p.Resolvers) != 1 || len(p.Strategies) != 3 { // pad 4, multiQ, then pad 2
		t.Errorf("max 1: %v %v", p, err)
	}
	r.Results = r.Results[10:11]
	if _, err := SelectDNSProfile(r, DNSSelectOptions{}); err == nil {
		t.Error("no honest resolver, yet a profile")
	}
}

// dohServer answers DoH POSTs: names to A addresses, and Team Cymru's
// TXT for addresses.
func dohServer(t *testing.T, a map[string]string, txt map[string]string) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", 400)
			return
		}
		q, _ := io.ReadAll(r.Body)
		if binary.BigEndian.Uint16(q) != 0 {
			http.Error(w, "nonzero ID", 400)
			return
		}
		name := dnsQueryName(q)
		if r.URL.Path == "/elsewhere" {
			name = "a.example"
		}
		resp := append([]byte(nil), q...)
		resp[2], resp[3] = 0x81, 0x80
		switch {
		case name == "broken.example":
			resp[0] = 1 // not the query's ID
		case name == "redirect.example":
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect) // keeps the POST: followed, it would answer
			return
		case name == "tc.example":
			resp[2] |= 0x02
		case name == "short.example":
			resp[7] = 1 // an answer advertised, but missing
		case name == "badlen.example":
			resp[7] = 1 // an A record of 3 bytes
			resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 192, 0, 2)
		case name == "5.2.0.192.origin.asn.cymru.com":
			resp[3], resp[7] = 0x83, 1 // NXDOMAIN advertising an answer it lacks
		case name == "2.2.0.192.origin.asn.cymru.com":
			resp[3] = 0x82 // SERVFAIL
		case name == "3.2.0.192.origin.asn.cymru.com":
			resp[7] = 1 // a TXT whose string runs past its record
			resp = append(resp, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 3, 9, '6', '4')
		case a[name] != "":
			resp[7] = 1
			ip := netip.MustParseAddr(a[name]).As4()
			resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			resp = append(resp, ip[:]...)
		case txt[name] != "":
			resp[7] = 1
			v := txt[name]
			resp = append(resp, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(v)+1))
			resp = append(resp, byte(len(v)))
			resp = append(resp, v...)
		case name == "servfail.example":
			resp[3] = 0x82
		default:
			resp[3] = 0x83
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	}))
	t.Cleanup(s.Close)
	return s
}

// dnsQueryName is a query's question name, dotted.
func dnsQueryName(q []byte) string {
	l, _, ok := readDNSName(q, dnsHeaderLen)
	if !ok {
		return ""
	}
	var parts []string
	for at := 0; at < len(l) && l[at] != 0; at += 1 + int(l[at]) {
		parts = append(parts, string(l[at+1:at+1+int(l[at])]))
	}
	return strings.Join(parts, ".")
}

func TestDoHResolver(t *testing.T) {
	s := dohServer(t, map[string]string{"a.example": "192.0.2.1"},
		map[string]string{"1.2.0.192.origin.asn.cymru.com": "64500 64501 | 192.0.2.0/24 | ZZ | test | 2026-01-01",
			"4.2.0.192.origin.asn.cymru.com": "4294967296 | 192.0.2.0/24 | ZZ | test | 2026-01-01",
			"6.2.0.192.origin.asn.cymru.com": " | 192.0.2.0/24 | ZZ | test | 2026-01-01"})
	d := &DoHResolver{URL: s.URL, Client: s.Client()}
	ctx := context.Background()
	got, err := d.Lookup(ctx, "a.example", 1)
	if err != nil || got.Rcode != 0 || len(got.Addrs) != 1 || got.Addrs[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	if got, err := d.Lookup(ctx, "nx.example", 1); err != nil || got.Rcode != 3 || len(got.Addrs) != 0 {
		t.Fatalf("nxdomain: %+v %v", got, err)
	}
	for _, n := range []string{"servfail.example", "broken.example"} {
		if _, err := d.Lookup(ctx, n, 1); err == nil {
			t.Errorf("%s: no error", n)
		}
	}
	asns, err := d.ASNs(ctx, netip.MustParseAddr("192.0.2.1"))
	if err != nil || len(asns) != 2 || asns[0] != 64500 || asns[1] != 64501 {
		t.Fatalf("asns %v %v", asns, err)
	}
	if asns, err := d.ASNs(ctx, netip.MustParseAddr("192.0.2.9")); err != nil || len(asns) != 0 {
		t.Fatalf("no route (NXDOMAIN): %v %v", asns, err)
	}
	for _, a := range []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("192.0.2.6"), {}} {
		if asns, err := d.ASNs(ctx, a); err == nil {
			t.Errorf("%v: a failed AS lookup read as %v", a, asns)
		}
	}
	for _, n := range []string{"redirect.example", "tc.example", "short.example", "badlen.example"} {
		if _, err := d.Lookup(ctx, n, 1); err == nil {
			t.Errorf("%s: no error", n)
		}
	}
	if _, err := (&DoHResolver{URL: "http://dns.example/dns-query"}).Lookup(ctx, "a.example", 1); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http: %v", err)
	}
	// No client means http.DefaultClient, as the application set it up
	// (here, trusting the test server).
	defer func(c *http.Client) { http.DefaultClient = c }(http.DefaultClient)
	http.DefaultClient = s.Client()
	if got, err := (&DoHResolver{URL: s.URL}).Lookup(ctx, "a.example", 1); err != nil || len(got.Addrs) != 1 {
		t.Errorf("the default client: %+v %v", got, err)
	}
	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 503) }))
	defer down.Close()
	if _, err := (&DoHResolver{URL: down.URL, Client: down.Client()}).Lookup(ctx, "a.example", 1); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("an HTTP error: %v", err)
	}
}

func TestCymruName(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":        "1.2.0.192.origin.asn.cymru.com",
		"::ffff:192.0.2.1": "1.2.0.192.origin.asn.cymru.com",
		"2001:db8::1":      "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com",
	} {
		if got := cymruName(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

// A suspect's TLS evidence comes from the checks that completed: none
// leaves it unknown.
func TestProbeSuspects(t *testing.T) {
	j := newProbeJudge(&fakeTrusted{}, nil)
	add := func(a string, tls map[string]DNSTLSResult, names ...string) {
		ad := netip.MustParseAddr(a)
		j.poisoned[ad] = map[string]bool{}
		for _, n := range names {
			j.poisoned[ad][n] = true
			if r, ok := tls[n]; ok {
				j.tlsSeen[tlsKey{ad, n}] = r
			}
		}
	}
	add("203.0.113.1", nil, "a", "b")
	add("203.0.113.2", map[string]DNSTLSResult{"a": DNSTLSInvalid}, "a", "b")
	add("203.0.113.3", map[string]DNSTLSResult{"a": DNSTLSInvalid, "b": DNSTLSValid}, "a", "b")
	got := j.suspects()
	if len(got) != 3 || got[0].TLSValid != nil || got[1].TLSValid == nil || *got[1].TLSValid || got[2].TLSValid == nil || !*got[2].TLSValid {
		t.Fatalf("%+v", got)
	}
}

// A probe cut short while checking marks nothing invalid: the checks that
// didn't complete are no evidence, so select can't reject on them.
func TestProbeDNSCancelledChecks(t *testing.T) {
	inject := newFakeResolver(t, "inject")
	ctx, cancel := context.WithCancel(context.Background())
	rep, err := ProbeDNS(ctx, DNSProbeConfig{
		Resolvers: []netip.AddrPort{inject.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example", "b.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.1"}}},
		TLSCheck: func(ctx context.Context, _ netip.Addr, _ string) DNSTLSResult {
			cancel()
			<-ctx.Done()
			return DNSTLSUnknown
		},
		Wait: 300 * time.Millisecond, Parallel: 1,
	})
	if !errors.Is(err, context.Canceled) || !rep.Incomplete {
		t.Fatalf("%v %+v", err, rep)
	}
	for _, s := range rep.Suspects {
		if s.TLSValid != nil {
			t.Fatalf("an unfinished check counted: %+v", s)
		}
	}
}

// A response that doesn't pair with the query, such as another's, isn't
// recorded.
func TestProbeDNSIgnoresStrays(t *testing.T) {
	f := newFakeResolver(t, "stray")
	rep, err := ProbeDNS(context.Background(), DNSProbeConfig{
		Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}}}, Wait: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := rep.Results[0]; r.Verdict != "honest" || len(r.Responses) != 1 {
		t.Fatalf("%+v", r)
	}
}

// A strategy whose wrong answer a client would take at a kept resolver
// is left out; one whose injected answer the reject
// list refuses, or whose first answer was only an error, keeps its honest
// answer.
func TestSelectInjected(t *testing.T) {
	no := false
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53", "192.0.2.12:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`, multiQ),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}},
		Suspects:   []DNSProbeSuspect{{Addr: "203.0.113.1", Names: []string{"a", "b"}, TLSValid: &no}},
	}
	honest := DNSProbeResponse{Verdict: "honest", Addrs: []string{"192.0.2.1"}, AfterMS: 100}
	cell := func(ri, si, ni int, resps ...DNSProbeResponse) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Injected: true, Responses: resps}
	}
	forged := DNSProbeResponse{Verdict: "poisoned", Addrs: []string{"203.0.113.2"}}
	r.Results = []DNSProbeResult{
		cell(0, 0, 0, DNSProbeResponse{Verdict: "poisoned", Addrs: []string{"203.0.113.1"}}, honest), // case: rejected, reached
		cell(0, 1, 1, forged, honest), cell(2, 1, 0, forged, honest), // pad 2: two unrejected forgeries
		{Resolver: 2, Strategy: 1, Name: 1, Verdict: "honest", Responses: []DNSProbeResponse{honest}},                               // pad 2 honest elsewhere, still left out
		cell(2, 2, 0, DNSProbeResponse{Verdict: "error", Rcode: 5, AfterMS: 10}, DNSProbeResponse{Verdict: "honest", AfterMS: 200}), // multiQ: an error, then honest within the grace
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.10:53 192.0.2.12:53" {
		t.Errorf("resolvers %v", p.Resolvers)
	}
	if got := strategyOrder(p); got != dnsSpec(caseQ)+"|"+dnsSpec(multiQ) {
		t.Errorf("strategies %s", got)
	}
}

// One forgery a client would take at a kept resolver drops the strategy;
// a resolver that lies to every query isn't kept, so its lies don't count.
func TestSelectForgeryAnyKept(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	w := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}}
	}
	r.Results = []DNSProbeResult{
		h(0, 0, 0), h(0, 0, 1), w(0, 0, 2), // case: one forgery at resolver 0
		h(0, 1, 0),                                     // pad 2
		w(1, 0, 0), w(1, 0, 1), w(1, 1, 0), w(1, 1, 1), // resolver 1 lies to everything
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.10:53" || strategyOrder(p) != dnsSpec(`{"pad":{"trail":2}}`) {
		t.Errorf("%v %s", p.Resolvers, strategyOrder(p))
	}
}

// Dropping a strategy can change the resolvers kept, so the check repeats:
// a forgery at a resolver kept only after the first drop counts too.
func TestSelectForgerySettles(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`, `{"pad":{"trail":8}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	w := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}}
	}
	// Resolver 0 is kept first (pad 8: a, b, c), pad 8 forges d there and
	// drops; resolver 1 is kept then (pad 2: a, b; case: c), and pad 2
	// forges d there, so it drops too, leaving case.
	r.Results = []DNSProbeResult{h(0, 2, 0), h(0, 2, 1), h(0, 2, 2), w(0, 2, 3), h(1, 1, 0), h(1, 1, 1), w(1, 1, 3), h(1, 0, 2)}
	p, err := SelectDNSProfile(r, DNSSelectOptions{MaxResolvers: 1})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.11:53" || strategyOrder(p) != dnsSpec(caseQ) {
		t.Errorf("%v %s", p.Resolvers, strategyOrder(p))
	}
}

// A strategy that ends lookups with errors ranks behind one answering as
// many pairs without.
func TestSelectErrorsRankLower(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`, `{"pad":{"trail":8}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}},
	}
	h := func(si, ni int) DNSProbeResult {
		return DNSProbeResult{Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	e := func(si, ni int) DNSProbeResult {
		return DNSProbeResult{Strategy: si, Name: ni, Verdict: "error", Responses: []DNSProbeResponse{{Verdict: "error", Rcode: 2}}}
	}
	tc := DNSProbeResult{Strategy: 1, Name: 3, Verdict: "unjudged", Responses: []DNSProbeResponse{{Verdict: "unjudged", TC: true}}}
	// case: a, b, errors c, d; pad 2: a, b, truncated d; pad 8: c, d.
	r.Results = []DNSProbeResult{h(0, 0), h(0, 1), e(0, 2), e(0, 3), h(1, 0), h(1, 1), tc, h(2, 2), h(2, 3)}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Join([]string{dnsSpec(`{"pad":{"trail":8}}`), dnsSpec(`{"pad":{"trail":2}}`), dnsSpec(caseQ)}, "|"); strategyOrder(p) != want {
		t.Errorf("got %s", strategyOrder(p))
	}
}

func TestDNSTLSCheck(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
	defer s.Close()
	port := netip.MustParseAddrPort(s.Listener.Addr().String()).Port()
	defer func(p uint16) { tlsCheckPort = p }(tlsCheckPort)
	tlsCheckPort = port
	check := DNSTLSCheck(s.Client(), 2*time.Second)
	lo := netip.MustParseAddr("127.0.0.1")
	ctx := context.Background()
	if got := check(ctx, lo, "example.com"); got != DNSTLSValid { // httptest's certificate is for example.com
		t.Errorf("its own name: %v", got)
	}
	if got := check(ctx, lo, "other.test"); got != DNSTLSInvalid {
		t.Errorf("another name: %v", got)
	}
	if got := DNSTLSCheck(nil, 2*time.Second)(ctx, lo, "example.com"); got != DNSTLSInvalid { // an unknown authority
		t.Errorf("no roots: %v", got)
	}
	s.Close()
	if got := check(ctx, lo, "example.com"); got != DNSTLSUnknown {
		t.Errorf("nothing listening: %v", got)
	}
}

// refusedOnce is a conn whose first read fails as an ICMP port
// unreachable does, which a censor can forge.
type refusedOnce struct {
	net.Conn
	done bool
}

func (c *refusedOnce) Read(b []byte) (int, error) {
	if !c.done {
		c.done = true
		return 0, syscall.ECONNREFUSED
	}
	return c.Conn.Read(b)
}

// A forged ICMP error doesn't end the listening: the answer after it is
// recorded.
func TestProbeDNSOutlastsICMP(t *testing.T) {
	f := newFakeResolver(t, "slow")
	rep, err := ProbeDNS(context.Background(), DNSProbeConfig{
		Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}}}, Wait: time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			return &refusedOnce{Conn: c}, err
		},
	})
	if err != nil || rep.Results[0].Verdict != "honest" {
		t.Fatalf("%v %+v", err, rep.Results)
	}
}

// A slow TLS check doesn't cost the real answer that follows an injected
// one: responses are collected for the whole wait, then judged. Checks of
// one (address, name) in flight at once are one check.
func TestProbeDNSSlowChecks(t *testing.T) {
	inject := newFakeResolver(t, "inject")
	var mu sync.Mutex
	calls := 0
	rep, err := ProbeDNS(context.Background(), DNSProbeConfig{
		Resolvers: []netip.AddrPort{inject.addr()}, Strategies: rawSpecs(t, "", caseQ, `{"pad":{"trail":2}}`), Names: []string{"a.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}}},
		TLSCheck: func(context.Context, netip.Addr, string) DNSTLSResult {
			mu.Lock()
			calls++
			mu.Unlock()
			time.Sleep(500 * time.Millisecond)
			return DNSTLSUnknown
		},
		Wait: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Verdict != "honest" || !r.Injected || len(r.Responses) != 2 {
			t.Errorf("%+v", r)
		}
	}
	if calls != 1 {
		t.Errorf("%d checks of one address for one name", calls)
	}
}

// countingConn counts reads.
type countingConn struct {
	net.Conn
	reads *atomic.Int32
}

func (c countingConn) Read(b []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(b)
}

// Only an answer wholly of the trusted answer's own addresses, a whole
// NOERROR answer, ends the listening early: one merely near them (an
// injector's can be), one mixed with another address, or a truncated
// one, doesn't.
func TestProbeDNSStopsOnExact(t *testing.T) {
	run := func(mode, trusted string) int32 {
		f := newFakeResolver(t, mode)
		var reads atomic.Int32
		if _, err := ProbeDNS(context.Background(), DNSProbeConfig{
			Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"},
			Trusted: &fakeTrusted{names: map[string][]string{"a.example": {trusted}}}, Wait: 300 * time.Millisecond,
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				c, err := d.DialContext(ctx, network, addr)
				return countingConn{c, &reads}, err
			},
		}); err != nil {
			t.Fatal(err)
		}
		return reads.Load()
	}
	if n := run("", "192.0.2.1"); n != 1 {
		t.Errorf("the exact answer didn't end the reading: %d reads", n)
	}
	if n := run("", "192.0.2.5"); n < 2 {
		t.Errorf("a near answer ended the reading: %d reads", n)
	}
	if n := run("tc", "192.0.2.1"); n < 2 {
		t.Errorf("a truncated answer ended the reading: %d reads", n)
	}
	if n := run("mixed", "192.0.2.1"); n < 2 {
		t.Errorf("a mixed answer ended the reading: %d reads", n)
	}
}

// refusedForever is a conn that only ever fails as an ICMP error does.
type refusedForever struct{ net.Conn }

func (refusedForever) Read([]byte) (int, error) { return 0, syscall.ECONNREFUSED }

// ICMP errors are read past only while the wait lasts.
func TestProbeDNSRefusedForever(t *testing.T) {
	f := newFakeResolver(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ProbeDNS(context.Background(), DNSProbeConfig{
			Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"},
			Trusted: &fakeTrusted{}, Wait: 100 * time.Millisecond,
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				c, err := d.DialContext(ctx, network, addr)
				return refusedForever{c}, err
			},
		})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("still reading past the wait")
	}
}

// One name, however spelt, is one name of evidence.
func TestProbeJudgeNameSpelling(t *testing.T) {
	j := newProbeJudge(&fakeTrusted{asns: map[string][]uint32{"192.0.2.1": {64500}, "203.0.113.9": {64999}}}, nil)
	has := j.trustedFor(context.Background(), DNSTrustedAnswer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	for _, n := range []string{"a.example", "A.Example.", "a.example."} {
		j.judge(context.Background(), probeResp{msg: answer(0, "203.0.113.9")}, has, n)
	}
	if got := j.poisoned[netip.MustParseAddr("203.0.113.9")]; len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

type wrappedTransport struct{ http.RoundTripper }

// A transport DNSTLSCheck can't copy the proxy of gives no answer rather
// than a direct check.
func TestDNSTLSCheckOtherTransport(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer s.Close()
	defer func(p uint16) { tlsCheckPort = p }(tlsCheckPort)
	tlsCheckPort = netip.MustParseAddrPort(s.Listener.Addr().String()).Port()
	c := &http.Client{Transport: wrappedTransport{s.Client().Transport}}
	if got := DNSTLSCheck(c, time.Second)(context.Background(), netip.MustParseAddr("127.0.0.1"), "example.com"); got != DNSTLSUnknown {
		t.Errorf("got %v", got)
	}
}

// TLS evidence is kept under the name as evidence is, however it was spelt.
func TestProbeJudgeTLSNameSpelling(t *testing.T) {
	var asked []string
	j := newProbeJudge(&fakeTrusted{asns: map[string][]uint32{"192.0.2.1": {64500}, "203.0.113.9": {64999}}}, func(_ context.Context, _ netip.Addr, n string) DNSTLSResult {
		asked = append(asked, n)
		return DNSTLSInvalid
	})
	has := j.trustedFor(context.Background(), DNSTrustedAnswer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	j.judge(context.Background(), probeResp{msg: answer(0, "203.0.113.9")}, has, "A.Example.")
	j.judge(context.Background(), probeResp{msg: answer(0, "203.0.113.9")}, has, "b.example")
	sus := j.suspects()
	if len(sus) != 1 || sus[0].TLSValid == nil || *sus[0].TLSValid || len(asked) != 2 || asked[0] != "a.example" {
		t.Fatalf("%+v asked %v", sus, asked)
	}
}

// A transport that skips verification, or an HTTPS proxy, gives no answer.
func TestDNSTLSCheckRefuses(t *testing.T) {
	ctx, lo := context.Background(), netip.MustParseAddr("127.0.0.1")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer s.Close()
	defer func(p uint16) { tlsCheckPort = p }(tlsCheckPort)
	tlsCheckPort = netip.MustParseAddrPort(s.Listener.Addr().String()).Port()
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if got := DNSTLSCheck(insecure, time.Second)(ctx, lo, "other.test"); got != DNSTLSUnknown { // it would read as valid
		t.Errorf("skipping verification: %v", got)
	}
	// s stands in for an HTTPS proxy: unfixed, the check would verify its
	// certificate against other.test and call the address invalid.
	ownDial := s.Client().Transport.(*http.Transport).Clone()
	ownDial.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return tls.Dial(network, addr, &tls.Config{InsecureSkipVerify: true}) // verifies nothing
	}
	if got := DNSTLSCheck(&http.Client{Transport: ownDial}, time.Second)(ctx, lo, "other.test"); got != DNSTLSUnknown {
		t.Errorf("its own TLS dialer: %v", got)
	}
	u, _ := url.Parse(s.URL)
	tr := s.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(u)
	if got := DNSTLSCheck(&http.Client{Transport: tr}, time.Second)(ctx, lo, "other.test"); got != DNSTLSUnknown {
		t.Errorf("an HTTPS proxy: %v", got)
	}
}

// select counts only answers within the client's attempt, and the profile
// records that attempt for ClientConfig.
func TestSelectTimeout(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53"},
		Strategies: rawSpecs(t, ""),
		Names:      []DNSProbeName{{Name: "a"}},
		Results:    []DNSProbeResult{{Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest", AfterMS: 1500}}}},
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil || p.TimeoutMS != 2000 {
		t.Fatalf("%+v %v", p, err)
	}
	cfg, err := p.ClientConfig()
	if err != nil || cfg.Timeout != 2*time.Second {
		t.Fatalf("%v %v", cfg.Timeout, err)
	}
	if p, err := SelectDNSProfile(r, DNSSelectOptions{Timeout: time.Second}); err == nil {
		t.Errorf("an answer past a 1 s attempt counted: %+v", p)
	}
	// Whole milliseconds: one recorded at the deadline may be past it.
	r.Results[0].Responses[0].AfterMS = 2000
	if _, err := SelectDNSProfile(r, DNSSelectOptions{}); err == nil {
		t.Error("an answer at the deadline counted")
	}
	if _, err := ParseDNSProfile([]byte(`{"resolvers":["192.0.2.53"],"timeout_ms":-1}`)); err == nil {
		t.Error("a negative timeout")
	}
}

func TestSelectTimeoutBounds(t *testing.T) {
	r := &DNSProbeReport{Resolvers: []string{"192.0.2.10:53"}, Strategies: rawSpecs(t, ""), Names: []DNSProbeName{{Name: "a"}},
		Results: []DNSProbeResult{{Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest", AfterMS: 10}}}}}
	for _, d := range []time.Duration{500 * time.Microsecond, 31 * time.Second, -time.Second} {
		if _, err := SelectDNSProfile(r, DNSSelectOptions{Timeout: d}); err == nil || !strings.Contains(err.Error(), "1 ms to 30 s") {
			t.Errorf("%v: %v", d, err)
		}
	}
	if _, err := ParseDNSProfile([]byte(`{"resolvers":["192.0.2.53"],"timeout_ms":3600000}`)); err == nil {
		t.Error("an hour's attempt accepted")
	}
	// The probe listened 1 s: a 2 s attempt can't be judged from it, and
	// the default is the wait.
	r.WaitMS = 1000
	if _, err := SelectDNSProfile(r, DNSSelectOptions{Timeout: 2 * time.Second}); err == nil || !strings.Contains(err.Error(), "wait") {
		t.Errorf("an attempt longer than the wait: %v", err)
	}
	if p, err := SelectDNSProfile(r, DNSSelectOptions{}); err != nil || p.TimeoutMS != 1000 {
		t.Errorf("the default: %+v %v", p, err)
	}
}

// replay ends a cell as the client would, by the bounds of its grace:
// an honest answer after an error or a truncated answer counts only well
// within errorGrace; a wrong one counts as taken anywhere in the attempt.
func TestReplay(t *testing.T) {
	rej := map[netip.Addr]bool{netip.MustParseAddr("203.0.113.1"): true}
	honest := DNSProbeResponse{Verdict: "honest", Addrs: []string{"192.0.2.1"}, AfterMS: 100}
	errAt := func(ms int64) DNSProbeResponse { return DNSProbeResponse{Verdict: "error", Rcode: 5, AfterMS: ms} }
	honestAt := func(ms int64) DNSProbeResponse { return DNSProbeResponse{Verdict: "honest", AfterMS: ms} }
	for _, c := range []struct {
		name  string
		resps []DNSProbeResponse
		want  int
	}{
		{"clean", []DNSProbeResponse{honest}, replayHonest},
		{"rejected first", []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.1"}}, honest}, replayHonest},
		{"mixed first, one rejected", []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.2", "203.0.113.1"}}, honest}, replayHonest},
		{"unrejected first", []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.2"}}, honest}, replayWrong},
		{"forged NXDOMAIN", []DNSProbeResponse{{Verdict: "empty", Rcode: 3}, honest}, replayWrong},
		{"honest but carrying a rejected address", []DNSProbeResponse{{Verdict: "honest", Addrs: []string{"192.0.2.1", "203.0.113.1"}}}, replayNone},
		{"honest within errorGrace of an error, floored", []DNSProbeResponse{errAt(10), honestAt(10 + 299)}, replayHonest},
		{"honest at errorGrace's edge", []DNSProbeResponse{errAt(10), honestAt(10 + 300)}, replayError},
		{"honest later: maybe past the grace", []DNSProbeResponse{errAt(10), honestAt(450)}, replayError},
		{"honest after a truncated answer, within", []DNSProbeResponse{{Verdict: "unjudged", TC: true, AfterMS: 10}, honestAt(200)}, replayHonest},
		{"honest after a truncated answer, later", []DNSProbeResponse{{Verdict: "unjudged", TC: true, AfterMS: 10}, honestAt(400)}, replayTruncated},
		{"a forgery late in the attempt: maybe taken", []DNSProbeResponse{errAt(10), {Verdict: "poisoned", Addrs: []string{"203.0.113.2"}, AfterMS: 1900}}, replayWrong},
		{"error only", []DNSProbeResponse{{Verdict: "error", Rcode: 2}}, replayError},
		{"SERVFAIL with TC is an error", []DNSProbeResponse{{Verdict: "error", Rcode: 2, TC: true}}, replayError},
		{"a held truncated answer outranks an error", []DNSProbeResponse{{Verdict: "unjudged", TC: true}, {Verdict: "error", Rcode: 2, AfterMS: 50}}, replayTruncated},
		{"a truncated answer within the grace outranks the error", []DNSProbeResponse{errAt(10), {Verdict: "unjudged", TC: true, AfterMS: 200}}, replayTruncated},
		{"a truncated answer maybe past the grace doesn't", []DNSProbeResponse{errAt(10), {Verdict: "unjudged", TC: true, AfterMS: 400}}, replayError},
		{"truncated only", []DNSProbeResponse{{Verdict: "unjudged", TC: true}}, replayTruncated},
		{"past the attempt", []DNSProbeResponse{{Verdict: "honest", AfterMS: 2000}}, replayNone},
		{"an unverified answer taken: neither credited nor wrong", []DNSProbeResponse{{Verdict: "unverified", Addrs: []string{"198.51.100.7"}}, honest}, replayNone},
		{"an unverified answer maybe past the grace keeps the error", []DNSProbeResponse{errAt(10), {Verdict: "unverified", Addrs: []string{"198.51.100.7"}, AfterMS: 450}}, replayError},
		{"silent", nil, replayNone},
	} {
		if got := replay(DNSProbeResult{Responses: c.resps}, rej, 2000); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// In select, a cell counts only as the bounds allow: each case here is
// its own strategy, so whether it was credited shows in the profile.
func TestSelectGrace(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53"},
		Strategies: rawSpecs(t, "", `{"pad":{"trail":2}}`, `{"pad":{"trail":4}}`, caseQ),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}},
	}
	cell := func(si, ni int, resps ...DNSProbeResponse) DNSProbeResult {
		return DNSProbeResult{Strategy: si, Name: ni, Verdict: "honest", Injected: true, Responses: resps}
	}
	refused := DNSProbeResponse{Verdict: "error", Rcode: 5, AfterMS: 10}
	r.Results = []DNSProbeResult{
		cell(1, 0, refused, DNSProbeResponse{Verdict: "honest", AfterMS: 250}), // within: credited for a
		cell(2, 1, refused, DNSProbeResponse{Verdict: "honest", AfterMS: 450}), // maybe past: not credited
		cell(3, 1, DNSProbeResponse{Verdict: "honest", AfterMS: 40}),           // clean: credited for b
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range p.Strategies {
		got = append(got, string(s))
	}
	if want := []string{dnsSpec(`{"pad":{"trail":2}}`), dnsSpec(caseQ)}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("strategies\n got %v\nwant %v", got, want)
	}
}

// Only an answer wholly of the trusted answer's addresses ends the
// listening: a mixed one may be refused by the client, which listens on.
func TestProbeTrustedExact(t *testing.T) {
	tr := &probeTrusted{DNSTrustedAnswer: DNSTrustedAnswer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}}
	for _, c := range []struct {
		msg  []byte
		want bool
	}{
		{answer(0, "192.0.2.1"), true},
		{answer(0, "192.0.2.2", "192.0.2.1"), true},
		{answer(0, "::ffff:192.0.2.1"), true},
		{answer(0, "192.0.2.1", "203.0.113.9"), false},
		{answer(0, "192.0.2.5"), false},
		{answer(0), false},
		{answer(3), false},
	} {
		if got := tr.exact(c.msg); got != c.want {
			t.Errorf("%v: got %v", DNSAnswerAddrs(c.msg), got)
		}
	}
	if (*probeTrusted)(nil).exact(answer(0, "192.0.2.1")) {
		t.Error("no trusted answer, yet exact")
	}
}

// Response times count from before the dial, as the client's attempt
// does.
func TestProbeDNSTimesTheDial(t *testing.T) {
	f := newFakeResolver(t)
	rep, err := ProbeDNS(context.Background(), DNSProbeConfig{
		Resolvers: []netip.AddrPort{f.addr()}, Strategies: rawSpecs(t, ""), Names: []string{"a.example"},
		Trusted: &fakeTrusted{names: map[string][]string{"a.example": {"192.0.2.1"}}}, Wait: time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			time.Sleep(150 * time.Millisecond)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil || len(rep.Results[0].Responses) != 1 || rep.Results[0].Responses[0].AfterMS < 150 {
		t.Fatalf("%v %+v", err, rep.Results)
	}
}

// strategyOrder is a profile's strategies as strings.
func strategyOrder(p *DNSProfile) string {
	var got []string
	for _, s := range p.Strategies {
		got = append(got, string(s))
	}
	return strings.Join(got, "|")
}

// A resolver that gives every strategy a wrong answer for a name lies
// about it whatever the shape: it is left out, and its lies count against
// no strategy.
func TestSelectLyingResolver(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	nx := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "empty", Responses: []DNSProbeResponse{{Verdict: "empty", Rcode: 3}}}
	}
	// Resolver 0: case answers a, b, c; both strategies get NXDOMAIN for d.
	// Resolver 1: pad 2 answers a and b.
	r.Results = []DNSProbeResult{h(0, 0, 0), h(0, 0, 1), h(0, 0, 2), nx(0, 0, 3), nx(0, 1, 3), h(1, 1, 0), h(1, 1, 1)}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.11:53" || strategyOrder(p) != dnsSpec(`{"pad":{"trail":2}}`) {
		t.Errorf("%v %s", p.Resolvers, strategyOrder(p))
	}
}

// Duplicate strategies (two nulls, or one spec twice) share their
// evidence: a forgery from either drops both, and the profile lists it
// once.
func TestSelectDuplicateStrategies(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53"},
		Strategies: []json.RawMessage{json.RawMessage("null"), json.RawMessage(dnsSpec(caseQ)), json.RawMessage(" null "), json.RawMessage(dnsSpec(caseQ))},
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}},
	}
	h := func(si, ni int) DNSProbeResult {
		return DNSProbeResult{Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	r.Results = []DNSProbeResult{
		h(0, 1), // the first null: honest
		{Strategy: 2, Name: 0, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}}, // its copy forges
		h(1, 0), h(3, 1),
	}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strategyOrder(p) != dnsSpec(caseQ) {
		t.Errorf("got %s", strategyOrder(p))
	}
}

// slowHeadServer completes TLS, then drops the connection without an HTTP
// answer.
func TestDNSTLSCheckValidThenDropped(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			c.Close()
		}
	}))
	s.StartTLS()
	defer s.Close()
	defer func(p uint16) { tlsCheckPort = p }(tlsCheckPort)
	tlsCheckPort = netip.MustParseAddrPort(s.Listener.Addr().String()).Port()
	if got := DNSTLSCheck(s.Client(), 2*time.Second)(context.Background(), netip.MustParseAddr("127.0.0.1"), "example.com"); got != DNSTLSValid {
		t.Errorf("a verified handshake, then no HTTP answer: %v", got)
	}
}

// The client reads past an ICMP error, as the probe does: a censor can
// forge one ahead of the real answer.
func TestDNSClientOutlastsICMP(t *testing.T) {
	f := newFakeResolver(t, "slow")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, network, addr)
			return &refusedOnce{Conn: conn}, err
		}})
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
}

// Drops that never settle fall back to their union, then keep adding:
// a resolver the union promotes has its strategies' forgeries checked
// too, so no strategy a client would take a forgery from survives.
func TestSelectForgeryUnionRechecks(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53", "192.0.2.12:53"},
		Strategies: rawSpecs(t, caseQ, `{"pad":{"trail":2}}`, `{"pad":{"trail":8}}`),
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	w := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}}
	}
	// One resolver kept: 0 (case: a, b, c; forges d) and 1 (pad 2: a, b;
	// forges c) take turns as each drop promotes the other; their union
	// promotes 2, where pad 8 answers a but forges b.
	r.Results = []DNSProbeResult{h(0, 0, 0), h(0, 0, 1), h(0, 0, 2), w(0, 0, 3), h(1, 1, 0), h(1, 1, 1), w(1, 1, 2), h(2, 2, 0), w(2, 2, 1)}
	if p, err := SelectDNSProfile(r, DNSSelectOptions{MaxResolvers: 1}); err == nil {
		t.Errorf("a strategy that forges at a resolver kept survived: %v %s", p.Resolvers, strategyOrder(p))
	}
}

// Duplicate strategies count once toward a resolver lying to every
// strategy: [case, pad, case] all forging one name is two strategies, all
// wrong, so the resolver is left out and its lies drop none of them.
func TestSelectLyingResolverDuplicates(t *testing.T) {
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53", "192.0.2.11:53"},
		Strategies: []json.RawMessage{json.RawMessage(dnsSpec(caseQ)), json.RawMessage(dnsSpec(`{"pad":{"trail":2}}`)), json.RawMessage(dnsSpec(caseQ))},
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}},
	}
	h := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	w := func(ri, si, ni int) DNSProbeResult {
		return DNSProbeResult{Resolver: ri, Strategy: si, Name: ni, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}}
	}
	// Resolver 0 answers a honestly by case and forges b to all three;
	// resolver 1 answers a and b by pad.
	r.Results = []DNSProbeResult{h(0, 0, 0), w(0, 0, 1), w(0, 1, 1), w(0, 2, 1), h(1, 1, 0), h(1, 1, 1)}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Resolvers, " ") != "192.0.2.11:53" || strategyOrder(p) != dnsSpec(`{"pad":{"trail":2}}`) {
		t.Errorf("%v %s", p.Resolvers, strategyOrder(p))
	}
}

// A spec's identity ignores member order and spacing: two orderings of
// one spec are one strategy, and a padded null is unshaped and comes out
// as null.
func TestSelectSpecIdentity(t *testing.T) {
	swapped := `{"rules":[{"do":[` + caseQ + `],"on":{"dir":"out","unit":"dns.query"}}],"shaping":1}`
	if specIdentity(json.RawMessage(dnsSpec(caseQ))) != specIdentity(json.RawMessage(swapped)) || specIdentity(json.RawMessage(" null ")) != "null" {
		t.Fatal("identities differ")
	}
	r := &DNSProbeReport{
		Resolvers:  []string{"192.0.2.10:53"},
		Strategies: []json.RawMessage{json.RawMessage(dnsSpec(caseQ)), json.RawMessage(swapped), json.RawMessage(" null ")},
		Names:      []DNSProbeName{{Name: "a"}, {Name: "b"}},
	}
	h := func(si, ni int) DNSProbeResult {
		return DNSProbeResult{Strategy: si, Name: ni, Verdict: "honest", Responses: []DNSProbeResponse{{Verdict: "honest"}}}
	}
	// case answers a; its reordered copy forges b; the padded null answers b.
	r.Results = []DNSProbeResult{h(0, 0),
		{Strategy: 1, Name: 1, Verdict: "poisoned", Responses: []DNSProbeResponse{{Verdict: "poisoned", Addrs: []string{"203.0.113.9"}}}},
		h(2, 1)}
	p, err := SelectDNSProfile(r, DNSSelectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strategyOrder(p) != "null" {
		t.Errorf("got %s", strategyOrder(p))
	}
}
