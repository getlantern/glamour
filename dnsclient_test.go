package glamour

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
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
	pc     net.PacketConn
	inject bool
	silent bool
	stray  bool // first a reply with another ID, from 10.0.0.2
	// dropname drops a query for blocked.example, as written in lower
	// case, as a censor drops a blocked name; slow answers after 200 ms;
	// servfail answers bad.example SERVFAIL; late sends the real answer
	// 500 ms after an injectrefused REFUSED.
	dropname, slow, servfail, late bool
	// dropmulti drops a query of more than one question unanswered;
	// injectrefused sends REFUSED ahead of the real answer; tc sets TC;
	// formerr answers every query FORMERR.
	dropmulti, injectrefused, tc, formerr bool
	lastID                                atomic.Uint32
	dropNext                              atomic.Int32 // drops this many queries, as loss does
	servfailMulti                         bool         // SERVFAIL to a query of more than one question
	refuseLate                            atomic.Bool  // turns on injectrefused with late, warm
	injectTC                              bool         // a truncated forged answer ahead of the real one
	tcMulti                               bool         // only a forged truncated answer to a query of more than one question
	badvers                               bool         // BADVERS, in OPT's extended rcode, to a query with an additional record
	mixed                                 bool         // an answer of 192.0.2.1 and 203.0.113.9
	refuseStream                          atomic.Bool  // only REFUSED, five of them 150 ms apart
	queries                               atomic.Int32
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
		f.dropmulti = f.dropmulti || m == "dropmulti"
		f.injectrefused = f.injectrefused || m == "injectrefused"
		f.tc = f.tc || m == "tc"
		f.formerr = f.formerr || m == "formerr"
		f.dropname = f.dropname || m == "dropname"
		f.slow = f.slow || m == "slow"
		f.servfail = f.servfail || m == "servfail"
		f.late = f.late || m == "late"
		f.servfailMulti = f.servfailMulti || m == "servfailmulti"
		f.injectTC = f.injectTC || m == "injecttc"
		f.tcMulti = f.tcMulti || m == "tcmulti"
		f.badvers = f.badvers || m == "badvers"
		f.mixed = f.mixed || m == "mixed"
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
		f.lastID.Store(uint32(binary.BigEndian.Uint16(q)))
		if f.dropNext.Load() > 0 {
			f.dropNext.Add(-1)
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
		if f.dropname && strings.Contains(string(q), "\x07blocked\x07example") {
			continue
		}
		if f.servfail && strings.Contains(strings.ToLower(string(name)), "\x03bad") {
			f.pc.WriteTo(reply(2, [4]byte{}, false), from)
			continue
		}
		if f.slow {
			time.Sleep(200 * time.Millisecond)
		}
		if f.mixed {
			r := reply(0, [4]byte{192, 0, 2, 1}, true)
			r[7] = 2
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9)
			f.pc.WriteTo(r, from)
			continue
		}
		if f.badvers && binary.BigEndian.Uint16(q[10:]) != 0 {
			r := reply(0, [4]byte{}, false)
			r[11] = 1
			r = append(r, 0, 0, dnsTypeOPT, 0x04, 0xd0, 1, 0, 0, 0, 0, 0)
			f.pc.WriteTo(r, from)
			continue
		}
		if f.refuseStream.Load() {
			r := reply(5, [4]byte{}, false)
			go func() {
				for range 5 {
					f.pc.WriteTo(r, from)
					time.Sleep(150 * time.Millisecond)
				}
			}()
			continue
		}
		if f.tcMulti && binary.BigEndian.Uint16(q[4:]) != 1 {
			r := reply(0, [4]byte{10, 0, 0, 9}, true)
			r[2] |= 0x02
			f.pc.WriteTo(r, from)
			continue
		}
		if f.servfailMulti && binary.BigEndian.Uint16(q[4:]) != 1 {
			f.pc.WriteTo(reply(2, [4]byte{}, false), from)
			continue
		}
		if binary.BigEndian.Uint16(q[4:]) != 1 || f.formerr {
			if !f.dropmulti || f.formerr {
				f.pc.WriteTo(reply(1, [4]byte{}, false), from)
			}
			continue
		}
		if f.injectrefused || f.refuseLate.Load() {
			f.pc.WriteTo(reply(5, [4]byte{}, false), from)
			if f.late || f.refuseLate.Load() {
				// The real answer: 300 ms late cold, inside the first
				// grace; 500 ms warm, past a loopback round trip's grace.
				r, wait := reply(0, [4]byte{192, 0, 2, 1}, true), 300*time.Millisecond
				if f.refuseLate.Load() {
					wait = 500 * time.Millisecond
				}
				go func() { time.Sleep(wait); f.pc.WriteTo(r, from) }()
				continue
			}
		}
		if f.tc {
			r := reply(0, [4]byte{192, 0, 2, 1}, true)
			r[2] |= 0x02
			f.pc.WriteTo(r, from)
			continue
		}
		if f.inject {
			f.pc.WriteTo(reply(0, [4]byte{10, 0, 0, 1}, true), from)
		}
		if f.injectTC {
			r := reply(0, [4]byte{10, 0, 0, 9}, true)
			r[2] |= 0x02
			f.pc.WriteTo(r, from)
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

const (
	multiQ = `{"insert":{"record":"question","copy":"pointer","type":255}}`
	caseQ  = `{"encode":{"field":"question.name","case":"random"}}`
)

func client(t *testing.T, cfg DNSClientConfig) *DNSClient {
	t.Helper()
	if cfg.Seed == nil {
		cfg.Seed = &[32]byte{}
	}
	c, err := NewDNSClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ask(t *testing.T, c *DNSClient, id uint16, name string) ([]byte, error) {
	t.Helper()
	return c.Exchange(context.Background(), stubQuery(id, name, 1, false))
}

// The client answers through a shaped strategy and returns the resolver's
// answer, with the caller's ID; on the wire each query has a fresh one.
func TestDNSClientAnswers(t *testing.T) {
	f := newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: []*Program{strategy(t, `{"encode":{"field":"question.name","chain":4}}`)}})
	resp, err := ask(t, c, 0, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 || binary.BigEndian.Uint16(resp) != 0 {
		t.Fatalf("answers %v, id %d", a, binary.BigEndian.Uint16(resp))
	}
	rnd, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	seen := map[uint32]bool{}
	for range 4 {
		if _, err := rnd.Exchange(context.Background(), stubQuery(0, "a.example", 1, false)); err != nil {
			t.Fatal(err)
		}
		seen[f.lastID.Load()] = true
	}
	if len(seen) < 3 {
		t.Fatalf("IDs on the wire: %v", seen)
	}
}

// A resolver that refuses a strategy (FORMERR to a multi-question query)
// gets the next one; the one that answered goes first after that, until
// Reset.
func TestDNSClientLearnsFromAnswers(t *testing.T) {
	f := newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, caseQ)}})
	sends := func(name string) int32 {
		before := f.queries.Load()
		if _, err := ask(t, c, 1, name); err != nil {
			t.Fatal(err)
		}
		return f.queries.Load() - before
	}
	if n := sends("a.example"); n != 2 {
		t.Fatalf("first query: %d sends", n)
	}
	if n := sends("b.example"); n != 1 {
		t.Fatalf("after an answer: %d sends", n)
	}
	c.Reset()
	if n := sends("c.example"); n != 2 {
		t.Fatalf("after Reset: %d sends", n)
	}
}

// One lost packet doesn't demote a shape that answered lately: it stays
// first, and the answer from the next strategy doesn't displace it.
func TestDNSClientLossDoesntDemote(t *testing.T) {
	f := newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 150 * time.Millisecond,
		Strategies: []*Program{strategy(t, caseQ), nil}})
	ask(t, c, 1, "a.example")
	f.dropNext.Store(1)
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatal(err)
	}
	if order, _ := c.strategyOrder(0); order[0] != 0 {
		t.Fatalf("after one loss the order is %v", order)
	}
}

// Silence from a shape that is dropped passes to the next strategy, the
// unshaped one listed last included, and other names still resolve: a
// censor that drops a name or a shape can't take the resolver away.
func TestDNSClientDropsPassToNextStrategy(t *testing.T) {
	f := newFakeResolver(t, "dropmulti")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 150 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, caseQ), nil}})
	for i := range 4 {
		if _, err := ask(t, c, uint16(i), "a.example"); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	g := newFakeResolver(t, "dropname")
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{g.addr()}, Timeout: 150 * time.Millisecond,
		Strategies: []*Program{nil, strategy(t, caseQ)}})
	if _, err := ask(t, c, 1, "blocked.example"); err != nil {
		t.Fatalf("the shaped strategy wasn't tried: %v", err)
	}
	for range 3 {
		ask(t, c, 2, "blocked.example")
	}
	if _, err := ask(t, c, 3, "a.example"); err != nil {
		t.Fatalf("a dropped name took the resolver away: %v", err)
	}
}

// Injected answers Accept refuses are skipped and the real one taken; an
// injected answer to a query the censor also drops costs the attempt and
// passes on, holding nothing against the shape or the resolver.
func TestDNSClientOutlastsInjection(t *testing.T) {
	f := newFakeResolver(t, "inject")
	notForged := func(resp []byte) bool {
		a := DNSAnswerA(resp)
		return len(a) > 0 && a[0] != netip.MustParseAddr("10.0.0.1")
	}
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Accept: notForged})
	resp, err := ask(t, c, 5, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
	never := func([]byte) bool { return false }
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Accept: never, Timeout: 100 * time.Millisecond,
		Strategies: []*Program{strategy(t, caseQ), strategy(t, `{"pad":{"trail":2}}`), nil}})
	start := time.Now()
	if _, err := ask(t, c, 6, "a.example"); err == nil {
		t.Fatal("an answer though Accept refuses all")
	}
	if el := time.Since(start); el > 350*time.Millisecond {
		t.Fatalf("refused answers held it %v, past two attempts", el)
	}
}

// A forged REFUSED ahead of a real answer that comes 300 ms later doesn't
// win before the resolver has a round trip (the first grace is 500 ms);
// nor does a stray ID.
func TestDNSClientOutlastsForgedErrors(t *testing.T) {
	f := newFakeResolver(t, "injectrefused", "late")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: []*Program{strategy(t, caseQ)}})
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
	s := newFakeResolver(t, "stray")
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{s.addr()}})
	resp, err := ask(t, c, 0x2000, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
}

// A dead first resolver costs two attempts, then the next answers; after
// that the resolver that answered goes first.
func TestDNSClientDeadResolver(t *testing.T) {
	dead, live := newFakeResolver(t, "silent"), newFakeResolver(t)
	var strats []*Program
	for range 4 {
		strats = append(strats, strategy(t, `{"pad":{"trail":2}}`))
	}
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr(), live.addr()}, Timeout: 100 * time.Millisecond,
		Strategies: append(strats, nil)})
	start := time.Now()
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
	if n, el := dead.queries.Load(), time.Since(start); n != silentRun || el > 400*time.Millisecond {
		t.Fatalf("the dead resolver got %d queries, %v", n, el)
	}
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatal(err)
	}
	if n := dead.queries.Load(); n != silentRun {
		t.Fatalf("the dead resolver went first after the other answered: %d queries", n)
	}
}

// A SERVFAIL passes to the next strategy and holds nothing against
// anything: other names resolve.
func TestDNSClientServfail(t *testing.T) {
	f := newFakeResolver(t, "servfail")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, caseQ), nil}})
	if _, err := ask(t, c, 1, "bad.example"); err == nil || !strings.Contains(err.Error(), "rcode 2") {
		t.Fatalf("got %v", err)
	}
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatal(err)
	}
	// A shape's SERVFAIL passes to the next strategy, which answers.
	g := newFakeResolver(t, "servfailmulti")
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{g.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, caseQ)}})
	if _, err := ask(t, c, 3, "a.example"); err != nil {
		t.Fatalf("errors cut the strategies short: %v", err)
	}
}

// A caller's deadline or cancel ends the exchange with its error, every
// time, never a resolver's; concurrent exchanges share the client.
func TestDNSClientCallerContext(t *testing.T) {
	f := newFakeResolver(t, "slow")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	for range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		_, err := c.Exchange(ctx, stubQuery(1, "a.example", 1, false))
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	start := time.Now()
	if _, err := c.Exchange(ctx, stubQuery(2, "a.example", 1, false)); !errors.Is(err, context.Canceled) || time.Since(start) > 150*time.Millisecond {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
	g := newFakeResolver(t)
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{g.addr()}, Strategies: []*Program{strategy(t, multiQ), strategy(t, caseQ)}, Timeout: 300 * time.Millisecond})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ask(t, c, uint16(i), "a.example"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

// An exchange in flight across a Reset records nothing in the new state.
func TestDNSClientResetDuringExchange(t *testing.T) {
	f := newFakeResolver(t, "slow")
	started := make(chan struct{})
	var once sync.Once
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			once.Do(func() { close(started) })
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}})
	done := make(chan error)
	go func() { _, err := ask(t, c, 1, "a.example"); done <- err }()
	<-started
	c.Reset()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	st := c.res[0]
	c.mu.Unlock()
	if !st.last.IsZero() || st.rtt != 0 {
		t.Fatalf("the old network's answer reached the new state: %+v", st)
	}
}

// A truncated answer comes back with ErrDNSTruncated; config errors.
func TestDNSClientTruncatedAndConfig(t *testing.T) {
	tc := newFakeResolver(t, "tc")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{tc.addr()}})
	if resp, err := ask(t, c, 4, "a.example"); !errors.Is(err, ErrDNSTruncated) || resp == nil {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := NewDNSClient(DNSClientConfig{}); err == nil {
		t.Fatal("no resolvers")
	}
	if _, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{tc.addr()}, Strategies: []*Program{compileSpec(t, `{"shaping":1}`)}}); err == nil {
		t.Fatal("a strategy without dns.query rules")
	}
}

// One loss on a cold start can't pin the next strategy: the one that was
// tried and lost goes behind it only until recentFor passes, then it is
// probed again in the caller's order.
func TestDNSClientColdLossReprobes(t *testing.T) {
	f := newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 150 * time.Millisecond,
		Strategies: []*Program{strategy(t, caseQ), nil}})
	f.dropNext.Store(1)
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
	if order, _ := c.strategyOrder(0); order[0] != 1 {
		t.Fatalf("after the lost try the order is %v", order)
	}
	c.mu.Lock()
	c.res[0].tried[0] = time.Now().Add(-recentFor - time.Second)
	c.mu.Unlock()
	if order, _ := c.strategyOrder(0); order[0] != 0 {
		t.Fatalf("after recentFor the preferred shape isn't probed first: %v", order)
	}
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatal(err)
	}
	if order, ok := c.strategyOrder(0); order[0] != 0 || !ok[0] {
		t.Fatalf("the probe's answer didn't restore it: %v %v", order, ok)
	}
}

// deadlineless is a routed conn that ignores deadlines.
type deadlineless struct{ net.Conn }

func (deadlineless) SetDeadline(time.Time) error     { return nil }
func (deadlineless) SetReadDeadline(time.Time) error { return nil }

// The timeout holds on a conn without deadlines.
func TestDNSClientTimeoutWithoutDeadlines(t *testing.T) {
	dead := newFakeResolver(t, "silent")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr()}, Timeout: 100 * time.Millisecond,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, network, addr)
			return deadlineless{conn}, err
		}})
	start := time.Now()
	if _, err := ask(t, c, 1, "a.example"); err == nil || time.Since(start) > time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}

// Error rcodes have a budget: a name every resolver answers SERVFAIL
// costs a few graces per resolver, not one per strategy.
func TestDNSClientErrorBudget(t *testing.T) {
	var rs []netip.AddrPort
	for range 3 {
		rs = append(rs, newFakeResolver(t, "servfail").addr())
	}
	var strats []*Program
	for range 6 {
		strats = append(strats, strategy(t, `{"pad":{"trail":2}}`))
	}
	c := client(t, DNSClientConfig{Resolvers: rs, Strategies: append(strats, nil)})
	start := time.Now()
	if _, err := ask(t, c, 1, "bad.example"); err == nil || !strings.Contains(err.Error(), "rcode 2") {
		t.Fatalf("got %v", err)
	}
	if el := time.Since(start); el > 3500*time.Millisecond {
		t.Fatalf("took %v", el)
	}
}

// A truncated answer comes back with ErrDNSTruncated even when a strict
// Accept would refuse its missing records.
func TestDNSClientTruncatedBeforeAccept(t *testing.T) {
	tc := newFakeResolver(t, "tc")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{tc.addr()}, Timeout: 300 * time.Millisecond, Accept: func(resp []byte) bool { return resp[2]&0x02 == 0 }})
	if _, err := ask(t, c, 1, "a.example"); !errors.Is(err, ErrDNSTruncated) {
		t.Fatalf("got %v", err)
	}
	// Nothing is learned from a truncated answer, which may be forged.
	c.mu.Lock()
	learned := !c.res[0].answered[0].IsZero() || c.res[0].rtt != 0
	c.mu.Unlock()
	if learned {
		t.Fatal("learned from a truncated answer")
	}
	// A forged truncated answer ahead of the real one loses to it.
	f := newFakeResolver(t, "injecttc")
	c = client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	resp, err := ask(t, c, 2, "a.example")
	if err != nil {
		t.Fatalf("a forged TC won: %v", err)
	}
	if a := DNSAnswerA(resp); len(a) != 1 || a[0] != real192 {
		t.Fatalf("took %v", a)
	}
}

// Once the resolver has a round trip, the grace after an error rcode is
// two of them and errorGrace, not the whole timeout, also on a conn
// without deadlines.
func TestDNSClientWarmGrace(t *testing.T) {
	for _, plain := range []bool{true, false} {
		f := newFakeResolver(t)
		cfg := DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: []*Program{strategy(t, caseQ)}}
		if !plain {
			cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, addr)
				return deadlineless{conn}, err
			}
		}
		c := client(t, cfg)
		if _, err := ask(t, c, 1, "a.example"); err != nil {
			t.Fatal(err)
		}
		f.refuseLate.Store(true) // REFUSED now, the answer only after 500 ms
		start := time.Now()
		_, err := ask(t, c, 2, "a.example")
		if el := time.Since(start); err == nil || el < errorGrace || el > 480*time.Millisecond {
			t.Fatalf("deadlines %v: got %v after %v", plain, err, el)
		}
	}
}

// When the re-probe finds the preferred shapes still blocked, the one that
// answered lately is still reached: silence doesn't end the resolver while
// it is to come.
func TestDNSClientReprobeReachesWhatWorks(t *testing.T) {
	var rs []netip.AddrPort
	for range 2 {
		rs = append(rs, newFakeResolver(t, "dropmulti").addr())
	}
	c := client(t, DNSClientConfig{Resolvers: rs, Timeout: 100 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, `{"insert":{"record":"question","copy":"labels"}}`), strategy(t, caseQ)}})
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	for ri := range c.res {
		for si := range c.res[ri].tried {
			if !c.res[ri].tried[si].IsZero() {
				c.res[ri].tried[si] = time.Now().Add(-recentFor - time.Second)
			}
		}
	}
	c.mu.Unlock()
	// The two blocked shapes' timeouts on the first resolver, then the one
	// that works there, not the second resolver's two timeouts first.
	start := time.Now()
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatalf("the re-probe failed the query: %v", err)
	}
	if el := time.Since(start); el > 330*time.Millisecond {
		t.Fatalf("the re-probe took %v", el)
	}
}

// A burst on a cold start stays on the preferred resolver: an attempt in
// flight isn't a failure.
func TestDNSClientBurstStaysPreferred(t *testing.T) {
	slow, other := newFakeResolver(t, "slow"), newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{slow.addr(), other.addr()}})
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ask(t, c, uint16(i), "a.example"); err != nil {
				t.Error(err)
			}
		}()
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()
	if n := other.queries.Load(); n != 0 {
		t.Fatalf("the less-preferred resolver got %d queries", n)
	}
}

// ageTried makes every failed try older than recentFor, as ten minutes on.
func ageTried(c *DNSClient) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ri := range c.res {
		for si := range c.res[ri].tried {
			if !c.res[ri].tried[si].IsZero() {
				c.res[ri].tried[si] = time.Now().Add(-recentFor - time.Second)
			}
		}
	}
}

// The error budget doesn't end a resolver before a re-probe reaches the
// strategy that answered there lately.
func TestDNSClientReprobeOutlastsErrors(t *testing.T) {
	f := newFakeResolver(t, "servfailmulti")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, `{"insert":{"record":"question","copy":"labels"}}`), strategy(t, caseQ)}})
	ask(t, c, 1, "a.example") // cold: the cap may end it before caseQ
	if _, err := ask(t, c, 2, "a.example"); err != nil {
		t.Fatal(err)
	}
	ageTried(c)
	if _, err := ask(t, c, 3, "a.example"); err != nil {
		t.Fatalf("the re-probe's errors ended the resolver: %v", err)
	}
}

// A forged truncated answer to one shape doesn't stop the others being
// tried, nor pin the lookups to it.
func TestDNSClientForgedTCPassesOn(t *testing.T) {
	f := newFakeResolver(t, "tcmulti")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, multiQ), strategy(t, caseQ)}})
	for i := range 3 {
		if _, err := ask(t, c, uint16(i), "a.example"); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if order, _ := c.strategyOrder(0); order[0] != 1 {
		t.Fatalf("the forged TC's shape still goes first: %v", order)
	}
}

// An extended rcode in OPT is an error, not NOERROR: BADVERS to a shape
// passes to the next strategy, which isn't learned in its place.
func TestDNSClientExtendedRcode(t *testing.T) {
	f := newFakeResolver(t, "badvers")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond,
		Strategies: []*Program{strategy(t, `{"insert":{"record":"opt","version":1}}`), strategy(t, caseQ)}})
	resp, err := ask(t, c, 1, "a.example")
	if err != nil || len(DNSAnswerA(resp)) != 1 {
		t.Fatalf("got %v, %v", DNSAnswerA(resp), err)
	}
	if _, ok := c.strategyOrder(0); ok[0] || !ok[1] {
		t.Fatalf("learned %v", ok)
	}
}

// A stream of forged errors doesn't stretch the grace past the first's.
func TestDNSClientGraceNotExtended(t *testing.T) {
	f := newFakeResolver(t)
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Strategies: []*Program{strategy(t, caseQ)}})
	if _, err := ask(t, c, 1, "a.example"); err != nil {
		t.Fatal(err)
	}
	f.refuseStream.Store(true)
	start := time.Now()
	_, err := ask(t, c, 2, "a.example")
	if el := time.Since(start); err == nil || el > 550*time.Millisecond {
		t.Fatalf("got %v after %v", err, el)
	}
}

// A truncated answer's error names the resolver that gave it, for the
// retry over TCP.
func TestDNSClientTruncatedNamesResolver(t *testing.T) {
	dead, tc := newFakeResolver(t, "silent"), newFakeResolver(t, "tc")
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr(), tc.addr()}, Timeout: 100 * time.Millisecond})
	_, err := ask(t, c, 1, "a.example")
	var te *DNSTruncatedError
	if !errors.Is(err, ErrDNSTruncated) || !errors.As(err, &te) || te.Resolver != tc.addr() {
		t.Fatalf("got %v", err)
	}
}

// Accept keeps what it was given: the answer returned is a different
// slice, so restoring the caller's ID, or the caller's own changes, don't
// reach what Accept may hold.
func TestDNSClientAcceptOwnsItsCopy(t *testing.T) {
	f := newFakeResolver(t)
	var kept []byte
	c := client(t, DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Accept: func(resp []byte) bool { kept = resp; return true }})
	resp, err := ask(t, c, 7, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	if got, wire := binary.BigEndian.Uint16(kept), uint16(f.lastID.Load()); got != wire {
		t.Fatalf("Accept's copy has ID %d, the wire's was %d", got, wire)
	}
	was := append([]byte(nil), kept...)
	resp[3] ^= 0xff
	if string(kept) != string(was) {
		t.Fatal("Accept's copy is the one returned")
	}
}
