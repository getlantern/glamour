package glamour

import (
	"context"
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
// refuses, so one client works across resolvers of different tolerance. It
// needs nothing outside glamour; a caller such as lantern-box's dnspool
// wraps it. It is safe for concurrent use.
type DNSClient struct {
	cfg     DNSClientConfig
	shapers []*DNSShaper // nil: send unshaped
	mu      sync.Mutex
	res     []resolverState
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
	// Dial, if set, opens the UDP socket to a resolver, so a caller can
	// route it; otherwise a net.Dialer does.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Accept, if set, judges an answer (NOERROR or NXDOMAIN) that pairs
	// with the query, such as a test for a poisoned one. One it refuses
	// counts against the strategy on that resolver, and the client keeps
	// listening, as an injected answer usually comes before the real one.
	Accept func(resp []byte) bool
	// Seed makes shaping deterministic, for tests.
	Seed *[32]byte
}

// refusedFor is how long a resolver's refusal of a strategy stands, as
// networks and censors change.
const refusedFor = 10 * time.Minute

type resolverState struct {
	refused []time.Time // per strategy: refused until
	pref    int         // the strategy that last got an answer
}

// NewDNSClient returns a client for cfg.
func NewDNSClient(cfg DNSClientConfig) (*DNSClient, error) {
	if len(cfg.Resolvers) == 0 {
		return nil, errors.New("glamour: dns client: no resolvers")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	strats := cfg.Strategies
	if len(strats) == 0 {
		strats = []*Program{nil}
	}
	c := &DNSClient{cfg: cfg, res: make([]resolverState, len(cfg.Resolvers))}
	for i, p := range strats {
		if p == nil {
			c.shapers = append(c.shapers, nil)
			continue
		}
		if !p.HasDNSRules() {
			return nil, fmt.Errorf("glamour: dns client: strategy %d has no dns.query rules", i)
		}
		env := Env{}
		if cfg.Seed != nil {
			s := *cfg.Seed
			s[31] ^= byte(i)
			env.Seed = &s
		}
		sh, err := p.NewDNSShaper(env)
		if err != nil {
			return nil, err
		}
		c.shapers = append(c.shapers, sh)
	}
	for i := range c.res {
		c.res[i].refused = make([]time.Time, len(c.shapers))
	}
	return c, nil
}

// attempt outcomes.
const (
	outAnswer  = iota
	outRefused // FORMERR, NOTIMP or REFUSED: the resolver won't take this shape
	outRejected
	outFailed // SERVFAIL, no answer, or a network error: the resolver's
)

// Exchange sends query, a stub query as a resolver library writes it, and
// returns the first answer (NOERROR or NXDOMAIN) a resolver gives it that
// Accept takes. It tries each resolver in order, each with its strategies
// in order from the one that last worked there, skipping those it refused
// lately; a resolver that fails or times out passes to the next.
func (c *DNSClient) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderLen {
		return nil, errors.New("glamour: dns client: not a DNS query")
	}
	var last error
	for ri, addr := range c.cfg.Resolvers {
		for _, si := range c.order(ri) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			shaped := query
			if sh := c.shapers[si]; sh != nil {
				shaped = sh.Shape(query)
			}
			resp, out, err := c.attempt(ctx, addr, shaped, query)
			switch out {
			case outAnswer:
				c.mu.Lock()
				c.res[ri].pref = si
				c.mu.Unlock()
				return resp, nil
			case outRefused, outRejected:
				if c.shapers[si] != nil {
					c.mu.Lock()
					c.res[ri].refused[si] = time.Now().Add(refusedFor)
					c.mu.Unlock()
				}
				last = fmt.Errorf("%s, strategy %d: %w", addr, si, err)
				continue
			}
			last = fmt.Errorf("%s: %w", addr, err)
			break // the resolver, not the shape: try the next one
		}
	}
	if last == nil {
		last = errors.New("every strategy refused lately")
	}
	return nil, fmt.Errorf("glamour: dns client: no answer: %w", last)
}

// order is the strategies to try on resolver ri: the one that last worked
// there, then the rest in order, less those it refused lately.
func (c *DNSClient) order(ri int) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &c.res[ri]
	now := time.Now()
	out := make([]int, 0, len(c.shapers))
	add := func(i int) {
		if now.After(st.refused[i]) {
			out = append(out, i)
		}
	}
	add(st.pref)
	for i := range c.shapers {
		if i != st.pref {
			add(i)
		}
	}
	return out
}

// attempt sends one shaped query and waits for a response that pairs with
// query, until the timeout.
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
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(shaped); err != nil {
		return nil, outFailed, err
	}
	buf := make([]byte, 65535)
	rejected := false
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if rejected {
				return nil, outRejected, errors.New("only answers Accept refused")
			}
			return nil, outFailed, err
		}
		resp := buf[:n]
		if !DNSResponseMatches(query, resp) {
			continue // a stray, or another query's
		}
		switch rcode := resp[3] & 0x0f; rcode {
		case 0, 3: // NOERROR, NXDOMAIN
			if c.cfg.Accept != nil && !c.cfg.Accept(resp) {
				rejected = true
				continue // the real answer may follow an injected one
			}
			return append([]byte(nil), resp...), outAnswer, nil
		case 1, 4, 5: // FORMERR, NOTIMP, REFUSED
			return nil, outRefused, fmt.Errorf("rcode %d", rcode)
		default:
			return nil, outFailed, fmt.Errorf("rcode %d", rcode)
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
