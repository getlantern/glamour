package glamour

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver answers on loopback UDP as a resolver would: an A record of
// 192.0.2.1 for the first question, FORMERR for a query of more than one
// question (as 8.8.8.8 and 1.1.1.1 do), or, with inject, a forged
// 10.0.0.1 answer first, then the real one, as an on-path injector races
// the resolver.
type fakeResolver struct {
	pc      net.PacketConn
	inject  bool
	silent  bool
	stray   bool // first a reply with another ID, from 10.0.0.2
	queries atomic.Int32
}

// newFakeResolver starts one; mode is "", "inject" or "silent", set
// before it serves.
func newFakeResolver(t *testing.T, mode ...string) *fakeResolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{pc: pc}
	for _, m := range mode {
		f.inject = f.inject || m == "inject"
		f.silent = f.silent || m == "silent"
		f.stray = f.stray || m == "stray"
	}
	t.Cleanup(func() { pc.Close() })
	go f.serve()
	return f
}

func (f *fakeResolver) addr() netip.AddrPort {
	return netip.MustParseAddrPort(f.pc.LocalAddr().String())
}

func (f *fakeResolver) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		f.queries.Add(1)
		q := buf[:n]
		if f.silent || n < dnsHeaderLen {
			continue
		}
		name, next, ok := readDNSName(q, dnsHeaderLen)
		if !ok || next+4 > n {
			continue
		}
		reply := func(rcode byte, ip [4]byte, answer bool) []byte {
			r := append([]byte(nil), q[:2]...)
			r = append(r, 0x81, 0x80|rcode, 0, 1, 0, 0, 0, 0, 0, 0)
			r = append(r, name...)
			r = append(r, q[next:next+4]...)
			if answer {
				r[7] = 1
				r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				r = append(r, ip[:]...)
			}
			return r
		}
		if binary.BigEndian.Uint16(q[4:]) != 1 {
			f.pc.WriteTo(reply(1, [4]byte{}, false), from)
			continue
		}
		if f.inject {
			f.pc.WriteTo(reply(0, [4]byte{10, 0, 0, 1}, true), from)
		}
		if f.stray {
			r := reply(0, [4]byte{10, 0, 0, 2}, true)
			r[1] ^= 1
			f.pc.WriteTo(r, from)
		}
		f.pc.WriteTo(reply(0, [4]byte{192, 0, 2, 1}, true), from)
	}
}

func strategy(t testing.TB, steps string) *Program {
	t.Helper()
	return compileSpec(t, dnsSpec(steps))
}

var real192 = netip.MustParseAddr("192.0.2.1")

// The client answers through a shaped strategy and returns the resolver's
// answer.
func TestDNSClientAnswers(t *testing.T) {
	f := newFakeResolver(t)
	var seed [32]byte
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"encode":{"field":"question.name","chain":4}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Exchange(context.Background(), stubQuery(1, "a.example", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("answers %v", a)
	}
}

// A resolver that refuses a strategy (FORMERR to a multi-question query)
// gets the next one, and the client remembers: the next query goes
// straight to the strategy that worked.
func TestDNSClientLearnsPerResolver(t *testing.T) {
	f := newFakeResolver(t)
	var seed [32]byte
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Seed: &seed, Strategies: []*Program{
		strategy(t, `{"insert":{"record":"question","copy":"pointer","type":255}}`),
		strategy(t, `{"encode":{"field":"question.name","case":"random"}}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		before := f.queries.Load()
		if _, err := c.Exchange(context.Background(), stubQuery(uint16(i), "a.example", 1, false)); err != nil {
			t.Fatal(err)
		}
		sent := f.queries.Load() - before
		if want := int32(map[bool]int{true: 2, false: 1}[i == 0]); sent != want {
			t.Fatalf("query %d took %d sends, want %d", i, sent, want)
		}
	}
	// Once the refusal lapses, the strategy that worked still goes first.
	c.mu.Lock()
	c.res[0].refused[0] = time.Time{}
	c.mu.Unlock()
	before := f.queries.Load()
	if _, err := c.Exchange(context.Background(), stubQuery(9, "a.example", 1, false)); err != nil {
		t.Fatal(err)
	}
	if sent := f.queries.Load() - before; sent != 1 {
		t.Fatalf("after the refusal lapsed: %d sends, want 1", sent)
	}
}

// A response with another ID, a stray or a spoof, is ignored, and the one
// that pairs is taken.
func TestDNSClientIgnoresStrays(t *testing.T) {
	f := newFakeResolver(t, "stray")
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Exchange(context.Background(), stubQuery(0x2000, "a.example", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
}

// An injected answer that Accept refuses is skipped, and the real one,
// which follows it, is taken.
func TestDNSClientOutlastsInjection(t *testing.T) {
	f := newFakeResolver(t, "inject")
	accept := func(resp []byte) bool {
		a := DNSAnswerA(resp)
		return len(a) > 0 && a[0] != netip.MustParseAddr("10.0.0.1")
	}
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Accept: accept})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Exchange(context.Background(), stubQuery(5, "a.example", 1, false))
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
}

// A resolver that never answers passes to the next after the timeout.
func TestDNSClientFallsThroughResolvers(t *testing.T) {
	dead, live := newFakeResolver(t, "silent"), newFakeResolver(t)
	var seed [32]byte
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr(), live.addr()}, Timeout: 100 * time.Millisecond, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"pad":{"trail":2}}`), nil}})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := c.Exchange(context.Background(), stubQuery(6, "a.example", 1, false)); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("took %v", el)
	}
	// A timeout is the resolver's, not the shape's: one try there, not one
	// per strategy.
	if n := dead.queries.Load(); n != 1 {
		t.Fatalf("the dead resolver got %d queries", n)
	}
	// Every strategy refused: an error, not a hang.
	only := newFakeResolver(t)
	c, _ = NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{only.addr()}, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"insert":{"record":"question","copy":"pointer"}}`)}})
	if _, err := c.Exchange(context.Background(), stubQuery(7, "a.example", 1, false)); err == nil || !strings.Contains(err.Error(), "rcode 1") {
		t.Fatalf("got %v", err)
	}
	if _, err := c.Exchange(context.Background(), stubQuery(8, "a.example", 1, false)); err == nil || !strings.Contains(err.Error(), "refused lately") {
		t.Fatalf("a refused strategy was tried again: %v", err)
	}
}

// What NewDNSClient refuses.
func TestDNSClientConfigErrors(t *testing.T) {
	if _, err := NewDNSClient(DNSClientConfig{}); err == nil {
		t.Fatal("no resolvers")
	}
	f := newFakeResolver(t)
	if _, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: []*Program{compileSpec(t, `{"shaping":1}`)}}); err == nil {
		t.Fatal("a strategy without dns.query rules")
	}
}
