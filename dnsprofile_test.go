package glamour

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// answer builds a response to stubQuery(1, "a.example", 1, false) with an
// answer record for each address, A or AAAA by its family, and rcode.
func answer(rcode byte, addrs ...string) []byte {
	r := stubQuery(1, "a.example", 1, false)
	r[2], r[3] = 0x81, 0x80|rcode
	binary.BigEndian.PutUint16(r[6:], uint16(len(addrs)))
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		typ, b := uint16(1), a.AsSlice()
		if a.Is6() {
			typ = 28
		}
		r = append(r, 0xc0, 12)
		r = binary.BigEndian.AppendUint16(r, typ)
		r = append(r, 0, 1, 0, 0, 0, 60)
		r = binary.BigEndian.AppendUint16(r, uint16(len(b)))
		r = append(r, b...)
	}
	return r
}

// cnameOnly is a NOERROR answer to stubQuery(1, "a.example", 1, false)
// carrying a CNAME and no address.
func cnameOnly() []byte {
	r := answer(0)
	r[7] = 1
	r = append(r, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, 'b', 0xc0, 14)
	return r
}

func TestDNSAnswerAddrs(t *testing.T) {
	got := DNSAnswerAddrs(answer(0, "192.0.2.1", "2001:db8::1"))
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.1") || got[1] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("got %v", got)
	}
	if a := DNSAnswerA(answer(0, "192.0.2.1", "2001:db8::1")); len(a) != 1 || !a[0].Is4() {
		t.Fatalf("A: %v", a)
	}
	for _, short := range [][]byte{nil, answer(0, "192.0.2.1")[:30]} {
		if got := DNSAnswerAddrs(short); len(got) != 0 {
			t.Fatalf("%x: %v", short, got)
		}
	}
}

func TestDNSAccept(t *testing.T) {
	accept := DNSAccept([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:bad::/48")})
	for _, c := range []struct {
		resp []byte
		want bool
	}{
		{answer(0, "192.0.2.1"), true},
		{answer(0, "192.0.2.1", "203.0.113.4"), false},
		{answer(0, "203.0.113.9"), false},
		{answer(0, "::ffff:203.0.113.9"), false}, // a v4-mapped AAAA, by the IPv4 reject
		{answer(0, "::ffff:192.0.2.1"), true},
		{answer(0, "2001:db8:bad::1"), false},
		{answer(0, "2001:db8::1"), true},
		// Public names resolve into every range: loopback, 0.0.0.0,
		// private and shared ones, Iran's injector's, multicast
		// (all-systems.mcast.net), so none is refused unless rejected.
		{answer(0, "224.0.0.1"), true},
		{answer(0, "ff02::1"), true},
		{answer(0, "127.0.0.1"), true},
		{answer(0, "0.0.0.0"), true},
		{answer(0, "10.10.34.34"), true},
		{answer(0, "192.168.1.10"), true},
		{answer(0, "10.0.0.1"), true},
		{answer(0, "100.100.1.1"), true},
		{answer(0, "fd00::1"), true},
		{answer(3), true}, // NXDOMAIN
		{answer(0), true}, // no data
		{cnameOnly(), true},
	} {
		if got := accept(c.resp); got != c.want {
			t.Errorf("%v: got %v", DNSAnswerAddrs(c.resp), got)
		}
	}
}

func TestDNSProfile(t *testing.T) {
	p, err := ParseDNSProfile([]byte(`{"country":"IR","resolvers":["192.0.2.53","[2001:db8::53]:5353","[2001:db8::54]","::ffff:192.0.2.55"],
		"strategies":[` + dnsSpec(caseQ) + `,null],"reject":["203.0.113.7","198.51.100.0/24","::ffff:192.0.2.200","::ffff:192.0.2.0/120"]}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := p.ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("[2001:db8::53]:5353"),
		netip.MustParseAddrPort("[2001:db8::54]:53"), netip.MustParseAddrPort("192.0.2.55:53")}
	if len(cfg.Resolvers) != len(want) {
		t.Fatalf("resolvers %v", cfg.Resolvers)
	}
	for i := range want {
		if cfg.Resolvers[i] != want[i] {
			t.Fatalf("resolvers %v", cfg.Resolvers)
		}
	}
	if len(cfg.Strategies) != 2 || cfg.Strategies[0] == nil || cfg.Strategies[1] != nil {
		t.Fatalf("strategies %v", cfg.Strategies)
	}
	wide, err := (&DNSProfile{Resolvers: []string{"192.0.2.53"}, Reject: []string{"::/64"}}).ClientConfig()
	if err != nil || !wide.Accept(answer(0, "::ffff:192.0.2.1")) {
		t.Fatalf("an IPv6 reject entry refused a v4-mapped answer: %v", err)
	}
	if cfg.Accept(answer(0, "203.0.113.7")) || cfg.Accept(answer(0, "198.51.100.4")) || !cfg.Accept(answer(0, "203.0.113.8")) ||
		cfg.Accept(answer(0, "192.0.2.200")) || cfg.Accept(answer(0, "192.0.2.9")) {
		t.Fatal("reject list not applied")
	}
	for in, want := range map[string]string{
		`{"resolvers":[]}`:                                           "no resolvers",
		`{"resolvers":["dns.example"]}`:                              "resolver",
		`{"resolvers":["192.0.2.53:0"]}`:                             "port 0",
		`{"resolvers":["0.0.0.0"]}`:                                  "unicast",
		`{"resolvers":["[ff02::1]:53"]}`:                             "unicast",
		`{"resolvers":["192.0.2.53"],"reject":["0.0.0.0/0"]}`:        "wider than /8",
		`{"resolvers":["192.0.2.53"],"reject":["10.0.0.0/7"]}`:       "wider than /8",
		`{"resolvers":["192.0.2.53"],"reject":["2001::/16"]}`:        "wider than /32",
		`{"resolvers":["192.0.2.53"],"reject":["::ffff:0:0/96"]}`:    "wider than /8",
		`{"resolvers":["192.0.2.53"],"reject":["::ffff:0:0/64"]}`:    "/96 or longer",
		`{"resolvers":["192.0.2.53"],"reject":["nope"]}`:             "reject",
		`{"resolvers":["192.0.2.53"],"strategies":[{"shaping":1}]}`:  "no dns.query rules",
		`{"resolvers":["192.0.2.53"],"strategies":[{"shaping":99}]}`: "strategy 0",
		`{"resolvers":"192.0.2.53"}`:                                 "dns profile",
	} {
		if _, err := ParseDNSProfile([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
}

// A profile's client outlasts injection by its Accept alone: the address
// an injector answers with, in the reject list, is refused, and the real
// answer that follows is taken.
func TestDNSProfileOutlastsInjection(t *testing.T) {
	f := newFakeResolver(t, "inject") // injects 10.0.0.1 ahead of the real answer
	p, err := ParseDNSProfile([]byte(`{"resolvers":["` + f.addr().String() + `"],"strategies":[null],"reject":["10.0.0.0/8"]}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := p.ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Timeout = time.Second
	c := client(t, cfg)
	resp, err := ask(t, c, 1, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
}
