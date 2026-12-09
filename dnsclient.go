package glamour

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// DNSClient sends a client's own DNS queries over UDP, each shaped by one
// of several strategies, to resolvers the caller chose (§17.6). Strategies
// and resolvers keep the caller's order, less those that failed lately
// without answering, which go last for at most 10 minutes and are then
// probed again; one that answered lately keeps its place. It never refuses
// a strategy or marks a resolver down, since an on-path censor can forge a
// refusal, a rejected answer or silence, and loss can fake silence: none
// of them keeps it from what works for longer than that. It needs nothing
// outside glamour; a caller such as lantern-box's dnspool wraps it. It is
// safe for concurrent use.
type DNSClient struct {
	cfg    DNSClientConfig
	strats []*Program // nil: send unshaped
	seed   [32]byte
	mu     sync.Mutex
	res    []resolverState
	gen    uint64 // bumped by Reset, so an Exchange across it records nothing
}

// DNSClientConfig configures a DNSClient.
type DNSClientConfig struct {
	// Resolvers, in order of preference. glamour has none of its own:
	// choose ones the censor leaves reachable.
	Resolvers []netip.AddrPort
	// Strategies are specs with dns.query rules, in order of preference; a
	// nil entry sends the query unshaped. None means unshaped only.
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
	// copy, as it came off the wire, with the wire's random ID rather than
	// the caller's. After one it refuses the client keeps listening, as an
	// injected answer usually comes before the real one.
	Accept func(resp []byte) bool
	// Seed makes shaping and query IDs deterministic, for tests.
	Seed *[32]byte
}

const (
	// recentFor is how long an answer keeps a strategy, or a resolver, in
	// its place, and how long one that failed without answering goes last.
	recentFor = 10 * time.Minute
	// silentRun is how many attempts in a row with no accepted answer and
	// no error rcode (silence, or only answers Accept refused) pass to the
	// next resolver; errorSwitches how many error rcodes do.
	silentRun     = 2
	errorSwitches = 2
	// After an error rcode, which an injector can forge ahead of the real
	// answer, an attempt keeps listening for two of the resolver's round
	// trips and errorGrace, or firstGrace before it has a round trip.
	errorGrace = 300 * time.Millisecond
	firstGrace = 500 * time.Millisecond
)

// ErrDNSTruncated wraps an answer with the TC bit set: the resolver had
// more than fits in UDP, so retry the query over TCP for the rest.
var ErrDNSTruncated = errors.New("glamour: dns client: answer truncated (TC), retry over TCP")

// DNSTruncatedError is the error Exchange returns with a truncated answer:
// it names the resolver that gave it, for the retry over TCP, and unwraps
// to ErrDNSTruncated.
type DNSTruncatedError struct {
	Resolver netip.AddrPort
}

func (e *DNSTruncatedError) Error() string {
	return fmt.Sprintf("%v, from %s", ErrDNSTruncated, e.Resolver)
}

func (e *DNSTruncatedError) Unwrap() error { return ErrDNSTruncated }

type resolverState struct {
	answered []time.Time   // per strategy: its last accepted answer here
	tried    []time.Time   // per strategy: its last attempt here
	shapers  []*DNSShaper  // per strategy: a shaper is one flow
	last     time.Time     // the last accepted answer from this resolver
	lastTry  time.Time     // the last attempt on this resolver
	rtt      time.Duration // a smoothed answer time, 0 until one answers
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

// Reset forgets what the client learned, for a network change: which
// strategies and resolvers answered, round trips, and shaper draws.
func (c *DNSClient) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.res = make([]resolverState, len(c.cfg.Resolvers))
	for i := range c.res {
		c.res[i].answered = make([]time.Time, len(c.strats))
		c.res[i].tried = make([]time.Time, len(c.strats))
		c.res[i].shapers = make([]*DNSShaper, len(c.strats))
	}
}

// attempt outcomes.
const (
	outAnswer    = iota
	outTruncated // only a truncated answer: retry over TCP
	outError     // an error rcode: the resolver is up, the shape or name isn't
	outRejected  // only answers Accept refused
	outSilent    // nothing paired
)

// Exchange sends query, a stub query as a resolver library writes it, and
// returns the first answer (NOERROR or NXDOMAIN) a resolver gives it that
// Accept takes, with query's ID; on the wire each query has a fresh random
// ID. Resolvers, and on each its strategies, go in rank order (rank). An
// error rcode passes to the next strategy, at most twice per resolver, and
// one to the unshaped query or to a strategy that answered there lately is
// the name's, ending that resolver; two attempts in a row that get only
// silence or answers Accept refuses pass to the next resolver for this
// pass, unless a strategy that answered there lately is still to come, and
// later passes resume where each resolver stopped, so every strategy is
// reached unless ctx ends. An
// accepted answer marks its strategy and resolver as answered; a failed
// attempt marks them tried. If ctx ends, it returns ctx's error. A
// truncated answer from a strategy that answered there lately returns at
// once with a *DNSTruncatedError naming the resolver, which unwraps to
// ErrDNSTruncated; any other is held while the rest are tried,
// and returned so if nothing better comes. Nothing is learned from one.
// When every resolver is silent, an exchange costs every strategy on every
// resolver, each up to Timeout: callers bound it with ctx's deadline.
func (c *DNSClient) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderLen {
		return nil, errors.New("glamour: dns client: not a DNS query")
	}
	resolvers, gen := c.resolverOrder()
	// Each resolver's strategies in rank order, worked through in passes:
	// a pass gives each resolver until two attempts in a row come back
	// silent (or only refused by Accept), so a dead resolver costs two
	// attempts before the next gets its turn, and later passes resume
	// where each stopped, so every strategy is reached unless ctx ends.
	type cursor struct {
		order    []int
		recentOK []bool
		next     int  // into order
		ahead    int  // strategies that answered here lately, still to try
		switches int  // error rcodes so far
		done     bool // finished: every strategy tried, or the name's error
	}
	cur := make([]cursor, len(resolvers))
	for k, ri := range resolvers {
		order, ok := c.strategyOrder(ri)
		cur[k] = cursor{order: order, recentOK: ok}
		for _, o := range ok {
			if o {
				cur[k].ahead++
			}
		}
	}
	var errs []error
	var held []byte // a truncated answer, for when nothing better comes
	var heldFrom netip.AddrPort
	for progress := true; progress; {
		progress = false
		for k, ri := range resolvers {
			cu := &cur[k]
			addr := c.cfg.Resolvers[ri]
			run := 0
			for !cu.done && cu.next < len(cu.order) && run < silentRun {
				progress = true
				si := cu.order[cu.next]
				cu.next++
				if err := ended(ctx); err != nil {
					return nil, err
				}
				q := append([]byte(nil), query...)
				c.newID(q)
				shaped := q
				if sh := c.shaper(ri, si); sh != nil {
					shaped = sh.Shape(q)
				}
				if cu.recentOK[si] {
					cu.ahead--
				}
				resp, out, rtt, err := c.attempt(ctx, ri, addr, shaped, q)
				if err := ended(ctx); err != nil {
					return nil, err // the caller's deadline or cancel, not the resolver's
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s, strategy %d: %w", addr, si, err))
				}
				switch out {
				case outAnswer:
					c.mu.Lock()
					if c.gen == gen {
						st := &c.res[ri]
						now := time.Now()
						st.answered[si], st.last = now, now
						if st.rtt == 0 {
							st.rtt = rtt
						} else {
							st.rtt = (3*st.rtt + rtt) / 4
						}
					}
					c.mu.Unlock()
					binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(query))
					return resp, nil
				case outTruncated:
					// Possibly forged to push the lookup to TCP, so nothing
					// is learned from it; from a strategy that answered here
					// lately it is taken as real, otherwise other strategies
					// are tried first and it is the fallback.
					if cu.recentOK[si] {
						binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(query))
						return resp, &DNSTruncatedError{Resolver: addr}
					}
					if held == nil {
						held, heldFrom = resp, addr
					}
					errs = append(errs, fmt.Errorf("%s, strategy %d: %w", addr, si, ErrDNSTruncated))
				}
				// Failed: tried, stamped after the attempt so one in
				// flight doesn't demote it for concurrent exchanges.
				c.mu.Lock()
				if c.gen == gen {
					now := time.Now()
					c.res[ri].tried[si], c.res[ri].lastTry = now, now
				}
				c.mu.Unlock()
				switch out {
				case outError:
					// From the unshaped query, or a shape that answered
					// here lately, the error is the name's: no other shape
					// mends it.
					run, cu.switches = 0, cu.switches+1
					// The cap waits for any strategy that answered here
					// lately: it is what a re-probe must still reach.
					if c.strats[si] == nil || cu.recentOK[si] || (cu.switches >= errorSwitches && cu.ahead == 0) {
						cu.done = true
					}
				default:
					if cu.ahead == 0 {
						run++
					}
				}
			}
		}
	}
	if held != nil {
		binary.BigEndian.PutUint16(held, binary.BigEndian.Uint16(query))
		return held, &DNSTruncatedError{Resolver: heldFrom}
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no strategy to try"))
	}
	return nil, fmt.Errorf("glamour: dns client: no answer: %w", errors.Join(errs...))
}

// ended is ctx's error, or DeadlineExceeded once its deadline has passed
// even if ctx hasn't noticed yet: a socket deadline taken from ctx can
// fire first, and its timeout is then the caller's, not the resolver's.
func ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		return context.DeadlineExceeded
	}
	return nil
}

// rank orders 0..n-1 by the caller's order, less those tried within
// recentFor that haven't answered within it, which go last: a strategy or
// resolver that answered lately, or hasn't been tried lately, keeps its
// place, so an answer from a later one can't pin it after one loss, and
// one that failed is tried again once recentFor passes. ok reports which
// answered lately.
func rank(answered, tried []time.Time, now time.Time) (order []int, ok []bool) {
	ok = make([]bool, len(answered))
	var later []int
	for i := range answered {
		ok[i] = !answered[i].IsZero() && now.Sub(answered[i]) < recentFor
		if !ok[i] && !tried[i].IsZero() && now.Sub(tried[i]) < recentFor {
			later = append(later, i)
		} else {
			order = append(order, i)
		}
	}
	return append(order, later...), ok
}

// resolverOrder is the resolvers in rank order, and the generation the
// exchange runs in.
func (c *DNSClient) resolverOrder() ([]int, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	last, tried := make([]time.Time, len(c.res)), make([]time.Time, len(c.res))
	for i := range c.res {
		last[i], tried[i] = c.res[i].last, c.res[i].lastTry
	}
	order, _ := rank(last, tried, time.Now())
	return order, c.gen
}

// strategyOrder is resolver ri's strategies in rank order, and which
// answered there lately.
func (c *DNSClient) strategyOrder(ri int) ([]int, []bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return rank(c.res[ri].answered, c.res[ri].tried, time.Now())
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

// shaper is resolver ri's shaper for strategy si, made on first use: a
// shaper is one flow (NewDNSShaper), so each resolver gets its own draws,
// until Reset.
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

var dnsBufs = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// attempt sends one shaped query and waits for a response that pairs with
// query, and reports an answer's round trip. An answer Accept refuses
// doesn't end it: it listens to the end. Nor does an error rcode, which an
// injector can forge ahead of the real answer: it listens for two of the
// resolver's round trips and errorGrace (firstGrace before it has one), and
// reports the error only if nothing better comes.
func (c *DNSClient) attempt(ctx context.Context, ri int, addr netip.AddrPort, shaped, query []byte) ([]byte, int, time.Duration, error) {
	deadline := time.Now().Add(c.cfg.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	actx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var conn net.Conn
	var err error
	if c.cfg.Dial != nil {
		conn, err = c.cfg.Dial(actx, "udp", addr.String())
	} else {
		var d net.Dialer
		conn, err = d.DialContext(actx, "udp", addr.String())
	}
	if err != nil {
		return nil, outSilent, 0, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	// The attempt's end, its timeout or the caller's cancel, closes the
	// conn too, for a routed one without deadlines.
	stop := context.AfterFunc(actx, func() { conn.Close() })
	defer stop()
	var grace *time.Timer // the same, for an error rcode's grace
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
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
	var truncated []byte
	// graceFrom ends the attempt two of the resolver's round trips and
	// errorGrace from now (firstGrace before it has one), unless sooner.
	// Only the first error or truncated answer starts it: later ones,
	// which an injector can send in a stream, don't extend it.
	graceFrom := func() {
		if grace != nil {
			return
		}
		wait := firstGrace
		if rtt > 0 {
			wait = 2*rtt + errorGrace
		}
		if g := time.Now().Add(wait); g.Before(deadline) {
			conn.SetReadDeadline(g)
			grace = time.AfterFunc(wait, func() { conn.Close() })
		}
	}
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if truncated != nil {
				return truncated, outTruncated, 0, nil
			}
			if errors.Is(err, net.ErrClosed) {
				err = os.ErrDeadlineExceeded // closed at the attempt's end
			}
			if why == nil {
				why = err
			}
			return nil, out, 0, why
		}
		resp := buf[:n]
		if !DNSResponseMatches(query, resp) {
			continue // a stray, or another query's
		}
		switch rcode := dnsRcode(resp); rcode {
		case 0, 3: // NOERROR, NXDOMAIN
			if resp[2]&0x02 != 0 {
				// Truncated: its records may be missing, so Accept can't
				// judge it, and an injector can forge one to push the
				// lookup to TCP; keep it, and listen on as for an error,
				// for an untruncated answer.
				if truncated == nil {
					truncated = append([]byte(nil), resp...)
				}
				graceFrom()
				continue
			}
			// Accept's copy is its own: the one returned, copied once it
			// is taken, is rewritten with the caller's ID and handed on.
			if c.cfg.Accept != nil && !c.cfg.Accept(append([]byte(nil), resp...)) {
				if out == outSilent {
					out, why = outRejected, errors.New("only answers Accept refused")
				}
				continue // the real answer may follow an injected one
			}
			return append([]byte(nil), resp...), outAnswer, time.Since(sent), nil
		default:
			out, why = outError, fmt.Errorf("rcode %d", rcode)
			graceFrom()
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

// dnsRcode is resp's full rcode: the header's four bits, and the eight
// above them in an OPT record's TTL (RFC 6891), so an extended error such
// as BADVERS (16) isn't read as NOERROR. A response it can't walk gives
// the header's bits alone.
func dnsRcode(resp []byte) int {
	rcode := int(resp[3] & 0x0f)
	off := dnsHeaderLen
	for i := 0; i < int(binary.BigEndian.Uint16(resp[4:])); i++ {
		_, next, ok := readDNSName(resp, off)
		if !ok {
			return rcode
		}
		off = next + 4
	}
	rrs := int(binary.BigEndian.Uint16(resp[6:])) + int(binary.BigEndian.Uint16(resp[8:])) + int(binary.BigEndian.Uint16(resp[10:]))
	for i := 0; i < rrs; i++ {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return rcode
		}
		if binary.BigEndian.Uint16(resp[next:]) == dnsTypeOPT {
			return int(resp[next+4])<<4 | rcode
		}
		off = next + 10 + int(binary.BigEndian.Uint16(resp[next+8:]))
	}
	return rcode
}
