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
	// with the query, such as a test for a poisoned one. One it refuses
	// counts against the strategy on that resolver, and the client keeps
	// listening, as an injected answer usually comes before the real one.
	Accept func(resp []byte) bool
	// Seed makes shaping and query IDs deterministic, for tests.
	Seed *[32]byte
}

const (
	// refusedFor is how long a resolver's refusal of a strategy stands, as
	// networks and censors change; downFor how long a resolver that
	// answered no strategy is skipped.
	refusedFor = 10 * time.Minute
	downFor    = 30 * time.Second
	// errorGrace is how long an attempt keeps listening after an error
	// rcode, which an injector can forge ahead of the real answer.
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
	c.res = make([]resolverState, len(c.cfg.Resolvers))
	for i := range c.res {
		c.res[i].refused = make([]time.Time, len(c.strats))
		c.res[i].shapers = make([]*DNSShaper, len(c.strats))
	}
}

// attempt outcomes.
const (
	outAnswer  = iota
	outRefused // FORMERR, NOTIMP or REFUSED: the resolver won't take this shape
	outRejected
	outFailed // SERVFAIL, no answer, or a network error
)

// Exchange sends query, a stub query as a resolver library writes it, and
// returns the first answer (NOERROR or NXDOMAIN) a resolver gives it that
// Accept takes, with query's ID. The query goes out with a fresh random ID.
// It tries each resolver in order, each with its strategies from the one
// that last worked there, skipping those it refused lately. A shaped
// strategy that is refused, rejected or unanswered passes to the next
// strategy on the same resolver; one unanswered counts against itself only
// if another then answers there, and a resolver that answers none is
// skipped for 30 s. An answer with TC set comes back with ErrDNSTruncated.
func (c *DNSClient) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderLen {
		return nil, errors.New("glamour: dns client: not a DNS query")
	}
	var errs []error
	for ri, addr := range c.cfg.Resolvers {
		order, ok := c.order(ri)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: down lately", addr))
			continue
		}
		var silent []int // shaped strategies that got no answer here
		alive := false   // the resolver sent something back
	strategies:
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
			resp, out, err := c.attempt(ctx, addr, shaped, q)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s, strategy %d: %w", addr, si, err))
			}
			switch {
			case out == outAnswer:
				c.mu.Lock()
				st := &c.res[ri]
				st.pref = si
				for _, s := range silent {
					// The resolver is up: what it dropped, it dropped.
					c.refuse(st, s)
				}
				c.mu.Unlock()
				binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(query))
				if resp[2]&0x02 != 0 {
					return resp, ErrDNSTruncated
				}
				return resp, nil
			case !changed:
				// Unshaped, or a strategy whose p drew no change: the
				// resolver's failure, not a shape's.
				if out == outFailed {
					break strategies
				}
				alive = true
			case out == outFailed:
				silent = append(silent, si)
			default:
				alive = true
				c.mu.Lock()
				c.refuse(&c.res[ri], si)
				c.mu.Unlock()
			}
		}
		// No strategy got an answer here; with no response at all, the
		// resolver is down for a while.
		if !alive {
			c.mu.Lock()
			c.res[ri].downUntil = time.Now().Add(downFor)
			c.mu.Unlock()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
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
// query. An answer Accept refuses, or an error rcode, which an injector can
// forge ahead of the real answer, doesn't end it: it keeps listening, for
// the rest of the timeout after a refused answer and errorGrace after an
// error rcode, and reports the worst only if nothing better comes.
func (c *DNSClient) attempt(ctx context.Context, addr netip.AddrPort, shaped, query []byte) ([]byte, int, error) {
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
		return nil, outFailed, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	// Close as well as expire, for a routed conn without deadlines.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)); conn.Close() })
	defer stop()
	if _, err := conn.Write(shaped); err != nil {
		return nil, outFailed, err
	}
	bp := dnsBufs.Get().(*[]byte)
	defer dnsBufs.Put(bp)
	buf := *bp
	out, why := outFailed, error(nil)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if why == nil {
				why = err
			}
			return nil, out, why
		}
		resp := buf[:n]
		if !DNSResponseMatches(query, resp) {
			continue // a stray, or another query's
		}
		switch rcode := resp[3] & 0x0f; rcode {
		case 0, 3: // NOERROR, NXDOMAIN
			if c.cfg.Accept != nil && !c.cfg.Accept(resp) {
				out, why = outRejected, errors.New("only answers Accept refused")
				continue // the real answer may follow an injected one
			}
			return append([]byte(nil), resp...), outAnswer, nil
		case 1, 4, 5: // FORMERR, NOTIMP, REFUSED
			if out != outRejected {
				out, why = outRefused, fmt.Errorf("rcode %d", rcode)
			}
		default:
			if why == nil {
				why = fmt.Errorf("rcode %d", rcode)
			}
		}
		// Give a forged error a moment to be followed by the real answer.
		grace := time.Now().Add(errorGrace)
		if dl, ok := ctx.Deadline(); !ok || grace.Before(dl) {
			conn.SetReadDeadline(grace)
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
