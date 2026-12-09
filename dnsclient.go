package glamour

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// DNSClient sends a client's own DNS queries over UDP, each shaped by one
// of several strategies, to resolvers the caller chose (§17.6). It learns,
// per resolver, which strategies that resolver answers and which it
// refuses or drops, so one client works across resolvers of different
// tolerance. It needs nothing outside glamour; a caller such as
// lantern-box's dnspool wraps it. It is safe for concurrent use.
type DNSClient struct {
	cfg    DNSClientConfig
	strats []*Program // nil: send unshaped
	seed   [32]byte
	mu     sync.Mutex
	res    []resolverState
	gen    uint64 // bumped by Reset, so an Exchange across it writes nothing
}

// DNSClientConfig configures a DNSClient.
type DNSClientConfig struct {
	// Resolvers are tried in order. glamour has none of its own: choose
	// ones the censor leaves reachable.
	Resolvers []netip.AddrPort
	// Strategies are specs with dns.query rules, tried in order; a nil
	// entry sends the query unshaped. None means unshaped only.
	Strategies []*Program
	// Timeout bounds one attempt, a query sent and its answer awaited.
	// Zero means 2 s.
	Timeout time.Duration
	// Dial, if set, opens the socket to a resolver, so a caller can route
	// it. Its conn must keep datagram boundaries, one DNS message per
	// Read and Write, as a UDP conn does; otherwise a net.Dialer's UDP.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Accept, if set, judges an answer (NOERROR or NXDOMAIN) that pairs
	// with the query, such as a test for a poisoned one; it gets its own
	// copy. One it refuses counts against the strategy on that resolver,
	// and the client keeps listening, as an injected answer usually comes
	// before the real one.
	Accept func(resp []byte) bool
	// Seed makes shaping and query IDs deterministic, for tests.
	Seed *[32]byte
}

const (
	// refusedFor is how long a resolver's refusal of a strategy stands, as
	// networks and censors change. downFor is how long a resolver is
	// skipped once downAfter exchanges in a row heard nothing from it.
	refusedFor = 10 * time.Minute
	downFor    = 30 * time.Second
	downAfter  = 3
	// silentRun is how many unanswered attempts in a row, within one
	// exchange, pass to the next resolver: one shape dropped is a shape,
	// two looks like the resolver.
	silentRun = 2
	// errorGrace is how long beyond two round trips an attempt keeps
	// listening after an error rcode, which an injector can forge ahead of
	// the real answer.
	errorGrace = 300 * time.Millisecond
)

// ErrDNSTruncated wraps an answer with the TC bit set: the resolver had
// more than fits in UDP, so retry the query over TCP for the rest.
var ErrDNSTruncated = errors.New("glamour: dns client: answer truncated (TC), retry over TCP")

type resolverState struct {
	refused   []time.Time  // per strategy: refused until
	shapers   []*DNSShaper // per strategy, made fresh when a refusal lapses
	pref      int          // the strategy that last got an answer
	downUntil time.Time
	unheard   int           // exchanges in a row that heard nothing back
	rtt       time.Duration // a smoothed answer time, 0 until one answers
}

// NewDNSClient returns a client for cfg.
func NewDNSClient(cfg DNSClientConfig) (*DNSClient, error) {
	if len(cfg.Resolvers) == 0 {
		return nil, errors.New("glamour: dns client: no resolvers")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	c := &DNSClient{cfg: cfg, strats: cfg.Strategies}
	if len(c.strats) == 0 {
		c.strats = []*Program{nil}
	}
	for i, p := range c.strats {
		if p != nil && !p.HasDNSRules() {
			return nil, fmt.Errorf("glamour: dns client: strategy %d has no dns.query rules", i)
		}
	}
	if cfg.Seed != nil {
		c.seed = *cfg.Seed
	} else if _, err := crand.Read(c.seed[:]); err != nil {
		return nil, err
	}
	c.Reset()
	return c, nil
}

// Reset forgets what the client learned about its resolvers, for a network
// change: refusals, preferences and shaper draws.
func (c *DNSClient) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.res = make([]resolverState, len(c.cfg.Resolvers))
	for i := range c.res {
		c.res[i].refused = make([]time.Time, len(c.strats))
		c.res[i].shapers = make([]*DNSShaper, len(c.strats))
	}
}

// attempt outcomes.
const (
	outAnswer   = iota
	outRefused  // FORMERR, NOTIMP or REFUSED: the resolver won't take this shape
	outRejected // only answers Accept refused
	outServfail // the name's trouble, not the shape's or the resolver's
	outSilent   // nothing paired: the resolver, the name or the shape dropped
)

// Exchange sends query, a stub query as a resolver library writes it, and
// returns the first answer (NOERROR or NXDOMAIN) a resolver gives it that
// Accept takes, with query's ID; on the wire each query has a fresh random
// ID. It tries each resolver in order, each with its strategies from the
// one that last worked there, skipping those it refused lately:
//   - a FORMERR, NOTIMP or REFUSED to a query the strategy changed, or an
//     answer Accept refuses, refuses the strategy there for 10 minutes;
//   - a SERVFAIL is the name's trouble: the next strategy, no penalty;
//   - silence is the resolver's, the name's or the shape's: the next
//     strategy, and a shape that was silent counts as refused once
//     another answers there; two silent attempts in a row pass to the
//     next resolver, and a resolver that three exchanges in a row heard
//     nothing from is skipped for 30 s.
//
// If ctx ends, it returns ctx's error and records nothing. An answer with
// TC set comes back with ErrDNSTruncated.
func (c *DNSClient) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderLen {
		return nil, errors.New("glamour: dns client: not a DNS query")
	}
	c.mu.Lock()
	gen := c.gen
	c.mu.Unlock()
	// record applies a change to resolver ri's state unless a Reset came
	// in between.
	record := func(ri int, f func(st *resolverState)) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.gen == gen {
			f(&c.res[ri])
		}
	}
	var errs []error
	for ri, addr := range c.cfg.Resolvers {
		order, ok := c.order(ri)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: down lately", addr))
			continue
		}
		var silent []int // shaped strategies that went unanswered here
		heard, run := false, 0
		for _, si := range order {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			q := append([]byte(nil), query...)
			c.newID(q)
			shaped, changed := q, false
			if sh := c.shaper(ri, si); sh != nil {
				shaped = sh.Shape(q)
				changed = string(shaped) != string(q)
			}
			resp, out, rtt, err := c.attempt(ctx, ri, addr, shaped, q)
			if ctx.Err() != nil {
				return nil, ctx.Err() // the caller's, not the resolver's: record nothing
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s, strategy %d: %w", addr, si, err))
			}
			if out == outSilent {
				run++
			} else {
				heard, run = true, 0
			}
			switch {
			case out == outAnswer:
				record(ri, func(st *resolverState) {
					st.pref, st.refused[si], st.unheard = si, time.Time{}, 0
					for _, s := range silent {
						c.refuse(st, s) // the resolver answers: what it dropped, it dropped
					}
					if st.rtt == 0 {
						st.rtt = rtt
					} else {
						st.rtt = (3*st.rtt + rtt) / 4
					}
				})
				binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(query))
				if resp[2]&0x02 != 0 {
					return resp, ErrDNSTruncated
				}
				return resp, nil
			case !changed || out == outServfail:
				// Unshaped, unchanged by a p that didn't fire, or the
				// name's trouble: nothing against the strategy.
			case out == outSilent:
				silent = append(silent, si)
			default:
				record(ri, func(st *resolverState) { c.refuse(st, si) })
			}
			if run >= silentRun {
				break
			}
		}
		record(ri, func(st *resolverState) {
			if heard {
				st.unheard = 0
				return
			}
			if st.unheard++; st.unheard >= downAfter {
				st.downUntil, st.unheard = time.Now().Add(downFor), 0
			}
		})
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("every strategy refused lately"))
	}
	return nil, fmt.Errorf("glamour: dns client: no answer: %w", errors.Join(errs...))
}

// newID gives q a fresh random ID, from the client's seed in tests.
func (c *DNSClient) newID(q []byte) {
	if c.cfg.Seed == nil {
		crand.Read(q[:2])
		return
	}
	c.mu.Lock()
	c.seed[0]++
	binary.BigEndian.PutUint16(q, uint16(c.seed[0])<<8|uint16(c.seed[1]))
	c.mu.Unlock()
}

// refuse marks strategy si refused on a resolver; its shaper is drawn
// afresh when the refusal lapses. Called with c.mu held.
func (c *DNSClient) refuse(st *resolverState, si int) {
	st.refused[si] = time.Now().Add(refusedFor)
	st.shapers[si] = nil
}

// shaper is resolver ri's shaper for strategy si, made on first use: a
// shaper is one flow (NewDNSShaper), so each resolver gets its own draws.
func (c *DNSClient) shaper(ri, si int) *DNSShaper {
	if c.strats[si] == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &c.res[ri]
	if st.shapers[si] == nil {
		env := Env{}
		if c.cfg.Seed != nil {
			s := c.seed
			s[30], s[31] = byte(ri), byte(si)
			env.Seed = &s
		}
		sh, err := c.strats[si].NewDNSShaper(env)
		if err != nil {
			return nil
		}
		st.shapers[si] = sh
	}
	return st.shapers[si]
}

// order is the strategies to try on resolver ri: the one that last worked
// there, then the rest in order, less those it refused lately; and false if
// the resolver is down.
func (c *DNSClient) order(ri int) ([]int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &c.res[ri]
	now := time.Now()
	if now.Before(st.downUntil) {
		return nil, false
	}
	out := make([]int, 0, len(c.strats))
	add := func(i int) {
		if now.After(st.refused[i]) {
			out = append(out, i)
		}
	}
	add(st.pref)
	for i := range c.strats {
		if i != st.pref {
			add(i)
		}
	}
	return out, true
}

var dnsBufs = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// attempt sends one shaped query and waits for a response that pairs with
// query, and reports the answer's round trip. An answer Accept refuses, or
// an error rcode, which an injector can forge ahead of the real answer,
// doesn't end it: it keeps listening, for the rest of the timeout after a
// refused answer, and after an error rcode for two of the resolver's round
// trips and errorGrace (the rest of the timeout before it has one), and
// reports the worst only if nothing better comes.
func (c *DNSClient) attempt(ctx context.Context, ri int, addr netip.AddrPort, shaped, query []byte) ([]byte, int, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if c.cfg.Dial != nil {
		conn, err = c.cfg.Dial(ctx, "udp", addr.String())
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "udp", addr.String())
	}
	if err != nil {
		return nil, outSilent, 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	// Close as well as expire, for a routed conn without deadlines.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)); conn.Close() })
	defer stop()
	sent := time.Now()
	if _, err := conn.Write(shaped); err != nil {
		return nil, outSilent, 0, err
	}
	c.mu.Lock()
	rtt := c.res[ri].rtt
	c.mu.Unlock()
	bp := dnsBufs.Get().(*[]byte)
	defer dnsBufs.Put(bp)
	buf := *bp
	out, why := outSilent, error(nil)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if why == nil {
				why = err
			}
			return nil, out, 0, why
		}
		resp := buf[:n]
		if !DNSResponseMatches(query, resp) {
			continue // a stray, or another query's
		}
		switch rcode := resp[3] & 0x0f; rcode {
		case 0, 3: // NOERROR, NXDOMAIN
			own := append([]byte(nil), resp...)
			if c.cfg.Accept != nil && !c.cfg.Accept(own) {
				out, why = outRejected, errors.New("only answers Accept refused")
				continue // the real answer may follow an injected one
			}
			return own, outAnswer, time.Since(sent), nil
		case 1, 4, 5: // FORMERR, NOTIMP, REFUSED
			if out != outRejected {
				out, why = outRefused, fmt.Errorf("rcode %d", rcode)
			}
		default: // SERVFAIL and the rest
			if out == outSilent {
				out, why = outServfail, fmt.Errorf("rcode %d", rcode)
			}
		}
		// Give a forged error time to be followed by the real answer:
		// two of the resolver's round trips and errorGrace, or the rest
		// of the timeout before it has answered once.
		if rtt > 0 {
			grace := time.Now().Add(2*rtt + errorGrace)
			if dl, ok := ctx.Deadline(); !ok || grace.Before(dl) {
				conn.SetReadDeadline(grace)
			}
		}
	}
}

// DNSAnswerA returns the A records of a response's answers, a helper for
// callers and tests.
func DNSAnswerA(resp []byte) []netip.Addr {
	if len(resp) < dnsHeaderLen {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(resp[4:])), int(binary.BigEndian.Uint16(resp[6:]))
	off := dnsHeaderLen
	for range qd {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return nil
		}
		off = next + 4
	}
	var out []netip.Addr
	for range an {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return out
		}
		typ := binary.BigEndian.Uint16(resp[next:])
		n := int(binary.BigEndian.Uint16(resp[next+8:]))
		if next+10+n > len(resp) {
			return out
		}
		if typ == 1 && n == 4 {
			out = append(out, netip.AddrFrom4([4]byte(resp[next+10:next+14])))
		}
		off = next + 10 + n
	}
	return out
}
