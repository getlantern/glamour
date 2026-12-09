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
		if binary.BigEndian.Uint16(q[4:]) != 1 || f.formerr {
			if !f.dropmulti || f.formerr {
				f.pc.WriteTo(reply(1, [4]byte{}, false), from)
			}
			continue
		}
		if f.injectrefused {
			f.pc.WriteTo(reply(5, [4]byte{}, false), from)
			if f.late {
				r := reply(0, [4]byte{192, 0, 2, 1}, true)
				go func() { time.Sleep(500 * time.Millisecond); f.pc.WriteTo(r, from) }()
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
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed, Strategies: []*Program{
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
	// Two silent attempts, then the next resolver; three exchanges in a
	// row that hear nothing, and the resolver is skipped for a while.
	if n := dead.queries.Load(); n != 2 {
		t.Fatalf("the dead resolver got %d queries", n)
	}
	for i := range 3 {
		if _, err := c.Exchange(context.Background(), stubQuery(uint16(16+i), "a.example", 1, false)); err != nil {
			t.Fatal(err)
		}
	}
	if n := dead.queries.Load(); n != 6 {
		t.Fatalf("a resolver down lately was tried again: %d queries", n)
	}
	// Every strategy refused: an error, not a hang.
	only := newFakeResolver(t)
	c, _ = NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{only.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed,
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

// A resolver that drops a shaped query unanswered gets the next strategy,
// and once another answers, the dropped one counts as refused there: the
// next query pays no timeout.
func TestDNSClientDroppedStrategy(t *testing.T) {
	f := newFakeResolver(t, "dropmulti")
	var seed [32]byte
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 150 * time.Millisecond, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"insert":{"record":"question","copy":"pointer"}}`), nil}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		start := time.Now()
		if _, err := c.Exchange(context.Background(), stubQuery(uint16(i), "a.example", 1, false)); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		c.mu.Lock()
		refused := time.Now().Before(c.res[0].refused[0])
		c.mu.Unlock()
		if !refused {
			t.Fatalf("query %d: the dropped strategy isn't refused", i)
		}
		if el := time.Since(start); i > 0 && el > 100*time.Millisecond {
			t.Fatalf("query %d waited %v on a strategy known to be dropped", i, el)
		}
	}
}

// A forged REFUSED ahead of the real answer doesn't win: the client keeps
// listening, takes the answer, and refuses nothing.
func TestDNSClientOutlastsForgedRefusal(t *testing.T) {
	f := newFakeResolver(t, "injectrefused")
	var seed [32]byte
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"encode":{"field":"question.name","case":"random"}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := c.Exchange(context.Background(), stubQuery(uint16(i), "a.example", 1, false)); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
}

// The query goes out with a fresh ID, not the caller's (sing-box's own
// lookups use 0), and the answer comes back with the caller's.
func TestDNSClientRandomizesID(t *testing.T) {
	f := newFakeResolver(t)
	c, err := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	for range 4 {
		resp, err := c.Exchange(context.Background(), stubQuery(0, "a.example", 1, false))
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(resp) != 0 {
			t.Fatal("the answer lost the caller's ID")
		}
		seen[f.lastID.Load()] = true
	}
	if len(seen) < 3 || seen[0] && len(seen) < 4 {
		t.Fatalf("IDs on the wire: %v", seen)
	}
}

// Reset forgets refusals; a truncated answer comes back with
// ErrDNSTruncated; a strategy whose p changed nothing isn't refused.
func TestDNSClientResetTruncatedAndUnchanged(t *testing.T) {
	f := newFakeResolver(t)
	var seed [32]byte
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"insert":{"record":"question","copy":"pointer"}}`)}})
	c.Exchange(context.Background(), stubQuery(1, "a.example", 1, false))
	if _, err := c.Exchange(context.Background(), stubQuery(2, "a.example", 1, false)); err == nil || !strings.Contains(err.Error(), "refused lately") {
		t.Fatalf("got %v", err)
	}
	c.Reset()
	if _, err := c.Exchange(context.Background(), stubQuery(3, "a.example", 1, false)); err == nil || !strings.Contains(err.Error(), "rcode 1") {
		t.Fatalf("after Reset the strategy wasn't tried: %v", err)
	}

	tc := newFakeResolver(t, "tc")
	c, _ = NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{tc.addr()}, Timeout: 300 * time.Millisecond})
	if resp, err := c.Exchange(context.Background(), stubQuery(4, "a.example", 1, false)); !errors.Is(err, ErrDNSTruncated) || resp == nil {
		t.Fatalf("truncated: %v", err)
	}

	fe := newFakeResolver(t, "formerr")
	never := compileSpec(t, `{"shaping":1,"rules":[{"on":{`+dnsOut+`,"p":0},"do":[{"pad":{"trail":4}}]}]}`)
	c, _ = NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{fe.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed, Strategies: []*Program{never}})
	for range 2 {
		if _, err := c.Exchange(context.Background(), stubQuery(5, "a.example", 1, false)); err == nil || !strings.Contains(err.Error(), "rcode 1") {
			t.Fatalf("an unchanged query's FORMERR refused the strategy: %v", err)
		}
	}
}

// Concurrent exchanges share the client; a cancelled context ends one at
// once, with the context's error.
func TestDNSClientConcurrentAndCancel(t *testing.T) {
	f := newFakeResolver(t)
	var seed [32]byte
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed, Strategies: []*Program{
		strategy(t, `{"insert":{"record":"question","copy":"pointer"}}`), strategy(t, `{"encode":{"field":"question.name","case":"random"}}`)}})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Exchange(context.Background(), stubQuery(uint16(i), "a.example", 1, false)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	dead := newFakeResolver(t, "silent")
	c, _ = NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr()}, Timeout: 5 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Exchange(ctx, stubQuery(6, "a.example", 1, false))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}

// A censor that drops a blocked name doesn't take the resolver down: with
// unshaped first, its silence passes to the shaped strategy, which
// answers, and other names still resolve.
func TestDNSClientNameDropNotResolverDown(t *testing.T) {
	f := newFakeResolver(t, "dropname")
	var seed [32]byte
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 150 * time.Millisecond, Seed: &seed,
		Strategies: []*Program{nil, strategy(t, `{"encode":{"field":"question.name","case":"random"}}`)}})
	if _, err := c.Exchange(context.Background(), stubQuery(1, "blocked.example", 1, false)); err != nil {
		t.Fatalf("the shaped strategy wasn't tried: %v", err)
	}
	if _, err := c.Exchange(context.Background(), stubQuery(2, "a.example", 1, false)); err != nil {
		t.Fatalf("one dropped name took the resolver down: %v", err)
	}
}

// A caller's cancel or deadline records nothing: the next query finds the
// resolver as it was.
func TestDNSClientCallerDeadlineRecordsNothing(t *testing.T) {
	f := newFakeResolver(t, "slow")
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}})
	for range downAfter + 1 {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := c.Exchange(ctx, stubQuery(1, "a.example", 1, false))
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	}
	if _, err := c.Exchange(context.Background(), stubQuery(2, "a.example", 1, false)); err != nil {
		t.Fatalf("the caller's deadlines took the resolver down: %v", err)
	}
}

// A SERVFAIL is the name's trouble: other names still resolve, and the
// strategy isn't refused.
func TestDNSClientServfailIsTheName(t *testing.T) {
	f := newFakeResolver(t, "servfail")
	var seed [32]byte
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Timeout: 300 * time.Millisecond, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"encode":{"field":"question.name","case":"random"}}`), nil}})
	for range downAfter + 1 {
		if _, err := c.Exchange(context.Background(), stubQuery(1, "bad.example", 1, false)); err == nil || !strings.Contains(err.Error(), "rcode 2") {
			t.Fatalf("got %v", err)
		}
	}
	c.mu.Lock()
	refused := time.Now().Before(c.res[0].refused[0])
	c.mu.Unlock()
	if refused {
		t.Fatal("a SERVFAIL refused the strategy")
	}
	if _, err := c.Exchange(context.Background(), stubQuery(2, "a.example", 1, false)); err != nil {
		t.Fatalf("SERVFAILs took the resolver down: %v", err)
	}
}

// A dead first resolver costs two attempts, not one per strategy.
func TestDNSClientDeadResolverCost(t *testing.T) {
	dead, live := newFakeResolver(t, "silent"), newFakeResolver(t)
	var seed [32]byte
	var strats []*Program
	for range 4 {
		strats = append(strats, strategy(t, `{"pad":{"trail":2}}`))
	}
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr(), live.addr()}, Timeout: 100 * time.Millisecond, Seed: &seed,
		Strategies: append(strats, nil)})
	start := time.Now()
	if _, err := c.Exchange(context.Background(), stubQuery(1, "a.example", 1, false)); err != nil {
		t.Fatal(err)
	}
	if n, el := dead.queries.Load(), time.Since(start); n != silentRun || el > 400*time.Millisecond {
		t.Fatalf("the dead resolver got %d queries, %v", n, el)
	}
}

// A forged REFUSED ahead of a real answer that takes 500 ms doesn't win:
// before the resolver has a round trip, the attempt listens to its end.
func TestDNSClientOutlastsForgedRefusalSlowAnswer(t *testing.T) {
	f := newFakeResolver(t, "injectrefused", "late")
	var seed [32]byte
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{f.addr()}, Seed: &seed,
		Strategies: []*Program{strategy(t, `{"encode":{"field":"question.name","case":"random"}}`)}})
	if _, err := c.Exchange(context.Background(), stubQuery(1, "a.example", 1, false)); err != nil {
		t.Fatal(err)
	}
}

// An exchange in flight across a Reset writes nothing into the new state.
func TestDNSClientResetDuringExchange(t *testing.T) {
	dead := newFakeResolver(t, "silent")
	c, _ := NewDNSClient(DNSClientConfig{Resolvers: []netip.AddrPort{dead.addr()}, Timeout: 100 * time.Millisecond})
	for range downAfter - 1 {
		c.Exchange(context.Background(), stubQuery(1, "a.example", 1, false))
	}
	done := make(chan struct{})
	go func() {
		c.Exchange(context.Background(), stubQuery(2, "a.example", 1, false))
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	c.Reset()
	<-done
	c.mu.Lock()
	st := c.res[0]
	c.mu.Unlock()
	if st.unheard != 0 || !st.downUntil.IsZero() {
		t.Fatalf("the old network's silence reached the new state: %+v", st)
	}
}
