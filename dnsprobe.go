package glamour

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// DNSTrusted is a path the censor can't touch, such as DoH through a
// proxy out of the country (DoHResolver): the probe judges every answer
// against it (§17.6).
type DNSTrusted interface {
	// Lookup resolves name: its rcode and the addresses of its answers.
	Lookup(ctx context.Context, name string, qtype uint16) (DNSTrustedAnswer, error)
	// ASNs returns the autonomous systems that originate a.
	ASNs(ctx context.Context, a netip.Addr) ([]uint32, error)
}

// DNSTrustedAnswer is a trusted path's answer.
type DNSTrustedAnswer struct {
	Rcode int
	Addrs []netip.Addr
}

// DNSProbeConfig is what ProbeDNS measures: every name under every
// strategy at every resolver.
type DNSProbeConfig struct {
	Country   string
	Resolvers []netip.AddrPort
	// Strategies are specs with dns.query rules; null sends the query
	// unshaped, the baseline every probe should include.
	Strategies []json.RawMessage
	// Names to look up: names the censor blocks, and some it doesn't.
	Names   []string
	QType   uint16 // zero means A
	Trusted DNSTrusted
	// TLSCheck, if set, reports whether a TLS handshake with addr for name
	// presents a valid certificate, from where the probe runs: the third
	// kind of evidence against an address (DNSTLSCheck).
	TLSCheck func(ctx context.Context, addr netip.Addr, name string) bool
	// Wait is how long each query is listened to, every response that
	// pairs recorded. Zero means 2 s.
	Wait time.Duration
	// Parallel bounds the queries in flight. Zero means 16.
	Parallel int
	// Dial opens the socket to a resolver; otherwise a net.Dialer's UDP.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Seed *[32]byte
}

// DNSProbeReport is what ProbeDNS measured, for SelectDNSProfile.
type DNSProbeReport struct {
	Country    string            `json:"country,omitempty"`
	Started    time.Time         `json:"started"`
	QType      uint16            `json:"qtype"`
	Resolvers  []string          `json:"resolvers"`
	Strategies []json.RawMessage `json:"strategies"`
	Names      []DNSProbeName    `json:"names"`
	Results    []DNSProbeResult  `json:"results"`
	// Suspects are the addresses poisoned answers carried, with the
	// evidence against each.
	Suspects []DNSProbeSuspect `json:"suspects,omitempty"`
}

// DNSProbeName is a name and its trusted answer.
type DNSProbeName struct {
	Name  string   `json:"name"`
	Rcode int      `json:"rcode"`
	Addrs []string `json:"addrs,omitempty"`
	ASNs  []uint32 `json:"asns,omitempty"`
	Error string   `json:"error,omitempty"` // the trusted lookup failed: answers for it go unjudged
}

// DNSProbeResult is one name under one strategy at one resolver.
type DNSProbeResult struct {
	Resolver int `json:"resolver"`
	Strategy int `json:"strategy"`
	Name     int `json:"name"`
	// Verdict is the best of the responses' verdicts: honest, poisoned,
	// empty, error, unjudged, or silent if none paired.
	Verdict string `json:"verdict"`
	// Injected is set when an honest answer came after one that wasn't:
	// the strategy works only if the client refuses the first.
	Injected  bool               `json:"injected,omitempty"`
	Responses []DNSProbeResponse `json:"responses,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// DNSProbeResponse is one response that paired with a query.
type DNSProbeResponse struct {
	AfterMS int64    `json:"after_ms"`
	Rcode   int      `json:"rcode"`
	TC      bool     `json:"tc,omitempty"`
	Addrs   []string `json:"addrs,omitempty"`
	// Verdict: honest (an address the trusted answer has, or in one of
	// its ASes, or no addresses where it has none), poisoned (addresses,
	// none of them so), empty (none where it has some), error (an error
	// rcode) or unjudged (no trusted answer).
	Verdict string `json:"verdict"`
}

// DNSProbeSuspect is an address a poisoned answer carried.
type DNSProbeSuspect struct {
	Addr string `json:"addr"`
	// Names it was the poisoned answer for.
	Names []string `json:"names"`
	// InTrusted is set if any trusted answer carries it.
	InTrusted bool `json:"in_trusted,omitempty"`
	// TLSValid is whether a handshake with it presented a valid
	// certificate for one of Names; absent if not checked.
	TLSValid *bool `json:"tls_valid,omitempty"`
}

const (
	probeVerdictHonest   = "honest"
	probeVerdictPoisoned = "poisoned"
	probeVerdictEmpty    = "empty"
	probeVerdictError    = "error"
	probeVerdictUnjudged = "unjudged"
	probeVerdictSilent   = "silent"
	// Suspects need at least this many names to be checked over TLS, and
	// so to be rejected; at most this many are checked.
	suspectMinNames = 2
	suspectTLSNames = 3
)

// probeVerdictRank orders verdicts, best first, for a result's verdict.
var probeVerdictRank = map[string]int{
	probeVerdictHonest: 0, probeVerdictPoisoned: 1, probeVerdictEmpty: 2,
	probeVerdictError: 3, probeVerdictUnjudged: 4, probeVerdictSilent: 5,
}

// ProbeDNS measures cfg, in-country: every name under every strategy at
// every resolver, each response that pairs judged against cfg.Trusted.
func ProbeDNS(ctx context.Context, cfg DNSProbeConfig) (*DNSProbeReport, error) {
	if len(cfg.Resolvers) == 0 || len(cfg.Strategies) == 0 || len(cfg.Names) == 0 {
		return nil, errors.New("glamour: dns probe: resolvers, strategies and names are all needed")
	}
	if cfg.Trusted == nil {
		return nil, errors.New("glamour: dns probe: no trusted path")
	}
	if cfg.QType == 0 {
		cfg.QType = 1
	}
	if cfg.Wait <= 0 {
		cfg.Wait = 2 * time.Second
	}
	if cfg.Parallel <= 0 {
		cfg.Parallel = 16
	}
	if cfg.Dial == nil {
		var d net.Dialer
		cfg.Dial = d.DialContext
	}
	progs := make([]*Program, len(cfg.Strategies))
	for i, raw := range cfg.Strategies {
		if string(raw) == "null" {
			continue
		}
		p, err := CompileJSON(raw, CompileOptions{})
		if err != nil {
			return nil, fmt.Errorf("glamour: dns probe: strategy %d: %w", i, err)
		}
		if !p.HasDNSRules() {
			return nil, fmt.Errorf("glamour: dns probe: strategy %d has no dns.query rules", i)
		}
		progs[i] = p
	}
	rep := &DNSProbeReport{Country: cfg.Country, Started: time.Now().UTC(), QType: cfg.QType, Strategies: cfg.Strategies}
	for _, r := range cfg.Resolvers {
		rep.Resolvers = append(rep.Resolvers, r.String())
	}
	j := newProbeJudge(cfg.Trusted)
	trusted := make([]*DNSTrustedAnswer, len(cfg.Names))
	for i, n := range cfg.Names {
		pn := DNSProbeName{Name: n}
		ans, err := cfg.Trusted.Lookup(ctx, n, cfg.QType)
		if err != nil {
			pn.Error = err.Error()
		} else {
			trusted[i] = &ans
			pn.Rcode = ans.Rcode
			pn.ASNs = j.trustedASNs(ctx, ans.Addrs)
			for _, a := range ans.Addrs {
				pn.Addrs = append(pn.Addrs, a.String())
				j.inTrusted[a.Unmap()] = true
			}
		}
		rep.Names = append(rep.Names, pn)
	}
	type cell struct{ ri, si, ni int }
	var cells []cell
	for ri := range cfg.Resolvers {
		for si := range cfg.Strategies {
			for ni := range cfg.Names {
				cells = append(cells, cell{ri, si, ni})
			}
		}
	}
	rep.Results = make([]DNSProbeResult, len(cells))
	sem := make(chan struct{}, cfg.Parallel)
	var wg sync.WaitGroup
	for k, c := range cells {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			res := DNSProbeResult{Resolver: c.ri, Strategy: c.si, Name: c.ni}
			resps, err := probeOnce(ctx, cfg, progs[c.si], cfg.Resolvers[c.ri], cfg.Names[c.ni])
			if err != nil {
				res.Error = err.Error()
			}
			res.Verdict = probeVerdictSilent
			bad := false
			for _, r := range resps {
				pr := j.judge(ctx, r, trusted[c.ni], cfg.Names[c.ni])
				res.Responses = append(res.Responses, pr)
				if probeVerdictRank[pr.Verdict] < probeVerdictRank[res.Verdict] {
					res.Verdict = pr.Verdict
				}
				if pr.Verdict == probeVerdictHonest && bad {
					res.Injected = true
				}
				bad = bad || pr.Verdict == probeVerdictPoisoned || pr.Verdict == probeVerdictEmpty
			}
			rep.Results[k] = res
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rep.Suspects = j.suspects(ctx, rep, cfg.TLSCheck)
	return rep, nil
}

type probeResp struct {
	after time.Duration
	msg   []byte
}

// probeOnce sends name, shaped by p (nil: unshaped), to r and returns
// every response that pairs with it within cfg.Wait.
func probeOnce(ctx context.Context, cfg DNSProbeConfig, p *Program, r netip.AddrPort, name string) ([]probeResp, error) {
	q, err := newDNSQuery(name, cfg.QType)
	if err != nil {
		return nil, err
	}
	shaped := q
	if p != nil {
		sh, err := p.NewDNSShaper(Env{Seed: cfg.Seed})
		if err != nil {
			return nil, err
		}
		shaped = sh.Shape(q)
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Wait)
	defer cancel()
	conn, err := cfg.Dial(ctx, "udp", r.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	sent := time.Now()
	if _, err := conn.Write(shaped); err != nil {
		return nil, err
	}
	var out []probeResp
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return out, nil // the wait is over
		}
		if DNSResponseMatches(q, buf[:n]) {
			out = append(out, probeResp{time.Since(sent), append([]byte(nil), buf[:n]...)})
		}
	}
}

// newDNSQuery is a stub resolver's query for name: a random ID, RD set,
// one question of class IN.
func newDNSQuery(name string, qtype uint16) ([]byte, error) {
	qn, err := encodeQName(strings.TrimSuffix(name, "."))
	if err != nil {
		return nil, fmt.Errorf("glamour: dns probe: name %q: %w", name, err)
	}
	q := make([]byte, dnsHeaderLen, dnsHeaderLen+len(qn)+4)
	rand.Read(q[:2])
	q[2], q[5] = 0x01, 1
	q = append(q, qn...)
	q = binary.BigEndian.AppendUint16(q, qtype)
	return binary.BigEndian.AppendUint16(q, 1), nil
}

// probeJudge judges responses against the trusted path, caching AS
// lookups, and collects the addresses poisoned answers carry.
type probeJudge struct {
	t         DNSTrusted
	mu        sync.Mutex
	asns      map[netip.Addr][]uint32
	inTrusted map[netip.Addr]bool
	poisoned  map[netip.Addr]map[string]bool // address: the names it was poisoned for
	nameASNs  map[*DNSTrustedAnswer]map[uint32]bool
}

func newProbeJudge(t DNSTrusted) *probeJudge {
	return &probeJudge{t: t, asns: map[netip.Addr][]uint32{}, inTrusted: map[netip.Addr]bool{},
		poisoned: map[netip.Addr]map[string]bool{}, nameASNs: map[*DNSTrustedAnswer]map[uint32]bool{}}
}

// asnsOf looks a's ASes up once; a failed lookup is no AS.
func (j *probeJudge) asnsOf(ctx context.Context, a netip.Addr) []uint32 {
	j.mu.Lock()
	got, ok := j.asns[a]
	j.mu.Unlock()
	if ok {
		return got
	}
	got, _ = j.t.ASNs(ctx, a)
	j.mu.Lock()
	j.asns[a] = got
	j.mu.Unlock()
	return got
}

func (j *probeJudge) trustedASNs(ctx context.Context, addrs []netip.Addr) []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	for _, a := range addrs {
		for _, n := range j.asnsOf(ctx, a.Unmap()) {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a] < out[b] })
	return out
}

func (j *probeJudge) judge(ctx context.Context, r probeResp, t *DNSTrustedAnswer, name string) DNSProbeResponse {
	pr := DNSProbeResponse{AfterMS: r.after.Milliseconds(), Rcode: dnsRcode(r.msg), TC: r.msg[2]&0x02 != 0}
	addrs := DNSAnswerAddrs(r.msg)
	for _, a := range addrs {
		pr.Addrs = append(pr.Addrs, a.String())
	}
	switch {
	case pr.Rcode != 0 && pr.Rcode != 3:
		pr.Verdict = probeVerdictError
	case t == nil:
		pr.Verdict = probeVerdictUnjudged
	case len(addrs) == 0:
		pr.Verdict = probeVerdictEmpty
		if len(t.Addrs) == 0 && pr.Rcode == t.Rcode {
			pr.Verdict = probeVerdictHonest
		}
	case pr.TC:
		pr.Verdict = probeVerdictUnjudged // its records may be cut short
	default:
		pr.Verdict = probeVerdictPoisoned
		for _, a := range addrs {
			if j.matches(ctx, a.Unmap(), t) {
				pr.Verdict = probeVerdictHonest
				break
			}
		}
		if pr.Verdict == probeVerdictPoisoned {
			j.mu.Lock()
			for _, a := range addrs {
				a = a.Unmap()
				if j.poisoned[a] == nil {
					j.poisoned[a] = map[string]bool{}
				}
				j.poisoned[a][name] = true
			}
			j.mu.Unlock()
		}
	}
	return pr
}

// matches reports whether a is in t's answer, or in one of its ASes.
func (j *probeJudge) matches(ctx context.Context, a netip.Addr, t *DNSTrustedAnswer) bool {
	for _, b := range t.Addrs {
		if b.Unmap() == a {
			return true
		}
	}
	j.mu.Lock()
	want, ok := j.nameASNs[t]
	j.mu.Unlock()
	if !ok {
		want = map[uint32]bool{}
		for _, n := range j.trustedASNs(ctx, t.Addrs) {
			want[n] = true
		}
		j.mu.Lock()
		j.nameASNs[t] = want
		j.mu.Unlock()
	}
	for _, n := range j.asnsOf(ctx, a) {
		if want[n] {
			return true
		}
	}
	return false
}

// suspects lists the poisoned addresses with the evidence against each,
// checking over TLS those that could be rejected.
func (j *probeJudge) suspects(ctx context.Context, rep *DNSProbeReport, check func(context.Context, netip.Addr, string) bool) []DNSProbeSuspect {
	var out []DNSProbeSuspect
	for a, names := range j.poisoned {
		s := DNSProbeSuspect{Addr: a.String(), InTrusted: j.inTrusted[a]}
		for n := range names {
			s.Names = append(s.Names, n)
		}
		sort.Strings(s.Names)
		if check != nil && !s.InTrusted && len(s.Names) >= suspectMinNames {
			valid := false
			for i, n := range s.Names {
				if i == suspectTLSNames || ctx.Err() != nil {
					break
				}
				if check(ctx, a, n) {
					valid = true
					break
				}
			}
			s.TLSValid = &valid
		}
		out = append(out, s)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Addr < out[b].Addr })
	return out
}

// DNSTLSCheck returns a TLSCheck for DNSProbeConfig: a handshake with
// addr:443 for name, verified against the system's roots, within timeout.
func DNSTLSCheck(timeout time.Duration) func(ctx context.Context, addr netip.Addr, name string) bool {
	return func(ctx context.Context, addr netip.Addr, name string) bool {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		d := tls.Dialer{Config: &tls.Config{ServerName: name}}
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, 443).String())
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
}
