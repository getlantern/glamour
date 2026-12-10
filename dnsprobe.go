package glamour

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// DNSTLSResult is what a TLS check of an address for a name found.
type DNSTLSResult int8

const (
	// DNSTLSUnknown: the check didn't complete (a timeout, a reset, no
	// TLS): no evidence either way.
	DNSTLSUnknown DNSTLSResult = iota
	// DNSTLSValid: a certificate valid for the name.
	DNSTLSValid
	// DNSTLSInvalid: a completed handshake whose certificate isn't valid
	// for the name.
	DNSTLSInvalid
)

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
	// TLSCheck, if set, asks whether an address answered for a name
	// serves it: a certificate valid for the name over TLS. Run it over
	// the trusted path (DNSTLSCheck with the trusted path's client), where
	// the censor can't interfere: from in-country, a blocked name's real
	// server can look as dead as a forged address.
	TLSCheck func(ctx context.Context, addr netip.Addr, name string) DNSTLSResult
	// Wait is how long each query is listened to, unless an answer
	// wholly of the trusted answer's own addresses comes first; every
	// response that pairs is recorded. Zero means 2 s.
	Wait time.Duration
	// Parallel bounds the queries in flight. Zero means 16.
	Parallel int
	// Dial opens the socket to a resolver; otherwise a net.Dialer's UDP.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Progress, if set, is called as queries finish.
	Progress func(done, total int)
	Seed     *[32]byte
}

// DNSProbeReport is what ProbeDNS measured, for SelectDNSProfile.
type DNSProbeReport struct {
	Country string    `json:"country,omitempty"`
	Started time.Time `json:"started"`
	// Incomplete is set when the probe was cut short: queries it didn't
	// run are "skipped". SelectDNSProfile refuses such a report.
	Incomplete bool   `json:"incomplete,omitempty"`
	QType      uint16 `json:"qtype"`
	// WaitMS is how long each query was listened to: select can't judge
	// an attempt longer than it.
	WaitMS     int64             `json:"wait_ms,omitempty"`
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
	// Verdict is the best of the responses' verdicts, in the order
	// honest, unverified, poisoned, empty, error, unjudged; silent if none
	// paired, skipped if the probe was cut short first.
	Verdict string `json:"verdict"`
	// Injected is set when an honest answer came after one that wasn't:
	// the strategy works only if the client refuses the first.
	Injected  bool               `json:"injected,omitempty"`
	Responses []DNSProbeResponse `json:"responses,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// DNSProbeResponse is one response that paired with a query.
type DNSProbeResponse struct {
	// AfterMS is when it came, timed from before the dial, as a client's
	// attempt is.
	AfterMS int64    `json:"after_ms"`
	Rcode   int      `json:"rcode"`
	TC      bool     `json:"tc,omitempty"`
	Addrs   []string `json:"addrs,omitempty"`
	// Verdict:
	//   - honest: a NOERROR answer with an address the trusted answer
	//     has, or in the same /24 (/48) as one, or with a certificate
	//     valid for the name; or the trusted answer's rcode where it has
	//     no addresses (an NXDOMAIN's addresses aside);
	//   - unverified: only in one of the trusted answer's ASes, which a
	//     forgery can be too (a CDN's, a big platform's), with no
	//     certificate check to settle it;
	//   - poisoned: addresses (under NOERROR or NXDOMAIN) with an invalid
	//     certificate, or all outside the trusted answer's ASes, or where
	//     the trusted answer has none (an honest DNS64 AAAA answer reads
	//     so too, but no TLS check runs for it, so it is never rejected);
	//   - empty: no addresses where the trusted answer has some, or a
	//     different rcode, or an NXDOMAIN carrying addresses not shown
	//     forged (honest or unverified) for a name that exists;
	//   - error: an error rcode;
	//   - unjudged: no trusted answer, or truncated.
	Verdict string `json:"verdict"`
}

// DNSProbeSuspect is an address a poisoned answer carried.
type DNSProbeSuspect struct {
	Addr string `json:"addr"`
	// Names it was the poisoned answer for.
	Names []string `json:"names"`
	// InTrusted is set if any trusted answer carries it.
	InTrusted bool `json:"in_trusted,omitempty"`
	// TLSValid is whether it presented a certificate valid for one of
	// Names: true if it did for any, false if checks completed for some
	// and none did, absent if no check completed.
	TLSValid *bool `json:"tls_valid,omitempty"`
}

const (
	probeVerdictHonest     = "honest"
	probeVerdictUnverified = "unverified"
	probeVerdictPoisoned   = "poisoned"
	probeVerdictEmpty      = "empty"
	probeVerdictError      = "error"
	probeVerdictUnjudged   = "unjudged"
	probeVerdictSilent     = "silent"
	probeVerdictSkipped    = "skipped"
	// suspectMinNames is how many names an address must be poisoned for
	// before it can be rejected.
	suspectMinNames = 2
	// probeTLSAddrs bounds the addresses of one response checked over TLS.
	probeTLSAddrs = 2
)

// probeVerdictRank orders verdicts, best first, for a result's verdict.
var probeVerdictRank = map[string]int{
	probeVerdictHonest: 0, probeVerdictUnverified: 1, probeVerdictPoisoned: 2, probeVerdictEmpty: 3,
	probeVerdictError: 4, probeVerdictUnjudged: 5, probeVerdictSilent: 6, probeVerdictSkipped: 7,
}

// ProbeDNS measures cfg, in-country: every name under every strategy at
// every resolver, each response that pairs judged against cfg.Trusted.
// If ctx ends first, it returns what it has, marked Incomplete, with
// ctx's error.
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
		if specIdentity(raw) == "null" {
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
	rep := &DNSProbeReport{Country: cfg.Country, Started: time.Now().UTC(), QType: cfg.QType, WaitMS: (cfg.Wait + time.Millisecond - 1).Milliseconds(), Strategies: cfg.Strategies}
	for _, r := range cfg.Resolvers {
		rep.Resolvers = append(rep.Resolvers, r.String())
	}
	j := newProbeJudge(cfg.Trusted, cfg.TLSCheck)
	trusted := make([]*probeTrusted, len(cfg.Names))
	for i, n := range cfg.Names {
		pn := DNSProbeName{Name: n}
		ans, err := cfg.Trusted.Lookup(ctx, n, cfg.QType)
		if err != nil {
			pn.Error = err.Error()
		} else {
			t := j.trustedFor(ctx, ans)
			trusted[i] = t
			pn.Rcode = ans.Rcode
			pn.ASNs = t.asnList
			for _, a := range ans.Addrs {
				pn.Addrs = append(pn.Addrs, a.String())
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
	for k, c := range cells {
		rep.Results[k] = DNSProbeResult{Resolver: c.ri, Strategy: c.si, Name: c.ni, Verdict: probeVerdictSkipped}
	}
	sem := make(chan struct{}, cfg.Parallel)
	var wg sync.WaitGroup
	var pmu sync.Mutex
	done := 0
	for k, c := range cells {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			res := DNSProbeResult{Resolver: c.ri, Strategy: c.si, Name: c.ni, Verdict: probeVerdictSilent}
			// Collect for the whole wait, stopping early only on an answer
			// wholly of the trusted answer's own addresses, then judge: a
			// slow check mustn't keep a later, real answer from being read.
			resps, err := probeOnce(ctx, cfg, progs[c.si], cfg.Resolvers[c.ri], cfg.Names[c.ni], trusted[c.ni].exact)
			if err != nil {
				res.Error = err.Error()
			}
			bad := false
			for _, r := range resps {
				pr := j.judge(ctx, r, trusted[c.ni], cfg.Names[c.ni])
				res.Responses = append(res.Responses, pr)
				if probeVerdictRank[pr.Verdict] < probeVerdictRank[res.Verdict] {
					res.Verdict = pr.Verdict
				}
				honest := pr.Verdict == probeVerdictHonest
				res.Injected = res.Injected || honest && bad
				bad = bad || !honest
			}
			if ctx.Err() != nil {
				return // cut short: left skipped
			}
			rep.Results[k] = res
			if cfg.Progress != nil {
				pmu.Lock()
				done++
				cfg.Progress(done, len(cells))
				pmu.Unlock()
			}
		}()
	}
	wg.Wait()
	rep.Suspects = j.suspects()
	if err := ctx.Err(); err != nil {
		rep.Incomplete = true
		return rep, err
	}
	return rep, nil
}

type probeResp struct {
	after time.Duration
	msg   []byte
}

// probeOnce sends name, shaped by p (nil: unshaped), to r and returns
// every response that pairs with it within cfg.Wait, or until one that
// stop accepts.
func probeOnce(ctx context.Context, cfg DNSProbeConfig, p *Program, r netip.AddrPort, name string, stop func([]byte) bool) ([]probeResp, error) {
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
	wctx, cancel := context.WithTimeout(ctx, cfg.Wait)
	defer cancel()
	// Timed from before the dial, as the client's attempt is.
	sent := time.Now()
	conn, err := cfg.Dial(wctx, "udp", r.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	closer := context.AfterFunc(wctx, func() { conn.Close() })
	defer closer()
	deadline, _ := wctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err := conn.Write(shaped); err != nil {
		return nil, err
	}
	var out []probeResp
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if wctx.Err() == nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)) {
				continue // an ICMP error a censor can forge: the real answer may follow
			}
			return out, nil // the wait is over
		}
		if DNSResponseMatches(q, buf[:n]) {
			msg := append([]byte(nil), buf[:n]...)
			out = append(out, probeResp{time.Since(sent), msg})
			if stop != nil && stop(msg) {
				return out, nil
			}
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

// probeTrusted is a name's trusted answer, with its ASes.
type probeTrusted struct {
	DNSTrustedAnswer
	asns    map[uint32]bool
	asnList []uint32
	asnsOK  bool // every address's ASes were looked up
}

// exact reports whether every address resp carries, at least one, is
// one of the trusted answer's own: the only early stop, as an injected
// answer can be near one or serve the name too (the GFW's pool holds real
// platforms' addresses), and a client refuses a mixed answer whose other
// address is rejected, listening on for a later one.
func (t *probeTrusted) exact(resp []byte) bool {
	if t == nil || resp[2]&0x02 != 0 || dnsRcode(resp) != 0 {
		return false // a truncated or error answer is judged unusable: listen on
	}
	addrs := DNSAnswerAddrs(resp)
	for _, a := range addrs {
		ok := false
		for _, b := range t.Addrs {
			ok = ok || a.Unmap() == b.Unmap()
		}
		if !ok {
			return false
		}
	}
	return len(addrs) > 0
}

// probeJudge judges responses against the trusted path, caching AS
// lookups and TLS checks, and collects the addresses poisoned answers
// carry.
type probeJudge struct {
	t         DNSTrusted
	check     func(context.Context, netip.Addr, string) DNSTLSResult
	mu        sync.Mutex
	asns      map[netip.Addr][]uint32  // successful lookups only
	tlsSeen   map[tlsKey]DNSTLSResult  // every check's result, unknown too
	tlsWait   map[tlsKey]chan struct{} // checks in flight
	inTrusted map[netip.Addr]bool
	poisoned  map[netip.Addr]map[string]bool // address: the names it was poisoned for
}

type tlsKey struct {
	a    netip.Addr
	name string
}

func newProbeJudge(t DNSTrusted, check func(context.Context, netip.Addr, string) DNSTLSResult) *probeJudge {
	return &probeJudge{t: t, check: check, asns: map[netip.Addr][]uint32{}, tlsSeen: map[tlsKey]DNSTLSResult{}, tlsWait: map[tlsKey]chan struct{}{},
		inTrusted: map[netip.Addr]bool{}, poisoned: map[netip.Addr]map[string]bool{}}
}

// asnsOf looks a's ASes up, caching only a lookup that succeeded.
func (j *probeJudge) asnsOf(ctx context.Context, a netip.Addr) ([]uint32, bool) {
	j.mu.Lock()
	got, ok := j.asns[a]
	j.mu.Unlock()
	if ok {
		return got, true
	}
	got, err := j.t.ASNs(ctx, a)
	if err != nil {
		return nil, false
	}
	j.mu.Lock()
	j.asns[a] = got
	j.mu.Unlock()
	return got, true
}

// tlsOf checks a for name once per probe, whatever the result (an
// address that drops port 443 isn't waited on again), sharing a check in
// flight.
func (j *probeJudge) tlsOf(ctx context.Context, a netip.Addr, name string) DNSTLSResult {
	if j.check == nil {
		return DNSTLSUnknown
	}
	k := tlsKey{a, name}
	for {
		j.mu.Lock()
		if got, ok := j.tlsSeen[k]; ok {
			j.mu.Unlock()
			return got
		}
		if w, ok := j.tlsWait[k]; ok {
			j.mu.Unlock()
			select {
			case <-w:
				continue
			case <-ctx.Done():
				return DNSTLSUnknown
			}
		}
		w := make(chan struct{})
		j.tlsWait[k] = w
		j.mu.Unlock()
		got := j.check(ctx, a, name)
		j.mu.Lock()
		if ctx.Err() == nil {
			j.tlsSeen[k] = got
		}
		delete(j.tlsWait, k)
		j.mu.Unlock()
		close(w)
		return got
	}
}

func (j *probeJudge) trustedFor(ctx context.Context, ans DNSTrustedAnswer) *probeTrusted {
	t := &probeTrusted{DNSTrustedAnswer: ans, asns: map[uint32]bool{}, asnsOK: true}
	for _, a := range ans.Addrs {
		a = a.Unmap()
		j.mu.Lock()
		j.inTrusted[a] = true
		j.mu.Unlock()
		got, ok := j.asnsOf(ctx, a)
		t.asnsOK = t.asnsOK && ok
		for _, n := range got {
			if !t.asns[n] {
				t.asns[n] = true
				t.asnList = append(t.asnList, n)
			}
		}
	}
	sort.Slice(t.asnList, func(a, b int) bool { return t.asnList[a] < t.asnList[b] })
	return t
}

func (j *probeJudge) judge(ctx context.Context, r probeResp, t *probeTrusted, name string) DNSProbeResponse {
	name = strings.ToLower(strings.TrimSuffix(name, ".")) // one name however spelt, for evidence and checks alike
	pr := DNSProbeResponse{AfterMS: r.after.Milliseconds(), Rcode: dnsRcode(r.msg), TC: r.msg[2]&0x02 != 0}
	addrs := DNSAnswerAddrs(r.msg)
	for i, a := range addrs {
		addrs[i] = a.Unmap()
		pr.Addrs = append(pr.Addrs, addrs[i].String())
	}
	switch {
	case pr.Rcode != 0 && pr.Rcode != 3:
		pr.Verdict = probeVerdictError
	case t == nil, pr.TC: // a truncated answer's records may be cut short
		pr.Verdict = probeVerdictUnjudged
	case len(addrs) == 0:
		pr.Verdict = probeVerdictEmpty
		if len(t.Addrs) == 0 && pr.Rcode == t.Rcode {
			pr.Verdict = probeVerdictHonest
		}
	case pr.Rcode != 0 && pr.Rcode == t.Rcode && len(t.Addrs) == 0:
		// NXDOMAIN where the name doesn't exist: honest to a stub, but any
		// address it carries is forged, so evidence.
		pr.Verdict = probeVerdictHonest
		j.recordPoisoned(addrs, name)
	default:
		pr.Verdict = j.judgeAddrs(ctx, addrs, t, name)
		if pr.Rcode != 0 && pr.Verdict != probeVerdictPoisoned {
			// An NXDOMAIN carrying addresses that aren't forged: a stub
			// reads the rcode, so it doesn't get them.
			pr.Verdict = probeVerdictEmpty
		}
		if pr.Verdict == probeVerdictPoisoned {
			j.recordPoisoned(addrs, name)
		}
	}
	return pr
}

// recordPoisoned notes addrs as poisoned answers for name.
func (j *probeJudge) recordPoisoned(addrs []netip.Addr, name string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, a := range addrs {
		if j.poisoned[a] == nil {
			j.poisoned[a] = map[string]bool{}
		}
		j.poisoned[a][name] = true
	}
}

// judgeAddrs judges an answer's addresses for name: honest if one is the
// trusted answer's, or near one, or serves the name over TLS; poisoned if
// a TLS check fails, or every address is outside the trusted answer's
// ASes; unverified otherwise.
func (j *probeJudge) judgeAddrs(ctx context.Context, addrs []netip.Addr, t *probeTrusted, name string) string {
	for _, a := range addrs {
		for _, b := range t.Addrs {
			if near(a, b.Unmap()) {
				return probeVerdictHonest
			}
		}
	}
	if len(t.Addrs) == 0 {
		return probeVerdictPoisoned // addresses for a name with none
	}
	invalid := false
	for i, a := range addrs {
		if i == probeTLSAddrs {
			break
		}
		switch j.tlsOf(ctx, a, name) {
		case DNSTLSValid:
			return probeVerdictHonest
		case DNSTLSInvalid:
			invalid = true
		}
	}
	if invalid {
		return probeVerdictPoisoned
	}
	if !t.asnsOK || len(t.asns) == 0 {
		return probeVerdictUnverified
	}
	for _, a := range addrs {
		got, ok := j.asnsOf(ctx, a)
		if !ok {
			return probeVerdictUnverified
		}
		for _, n := range got {
			if t.asns[n] {
				return probeVerdictUnverified
			}
		}
	}
	return probeVerdictPoisoned
}

// near reports whether a and b share a /24 (IPv4) or /48 (IPv6).
func near(a, b netip.Addr) bool {
	if a.Is4() != b.Is4() {
		return false
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	pf, _ := a.Prefix(bits)
	return pf.Contains(b)
}

// suspects lists the poisoned addresses with the evidence against each,
// from the TLS checks the judging ran.
func (j *probeJudge) suspects() []DNSProbeSuspect {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []DNSProbeSuspect
	for a, names := range j.poisoned {
		s := DNSProbeSuspect{Addr: a.String(), InTrusted: j.inTrusted[a]}
		valid, invalid := false, false
		for n := range names {
			s.Names = append(s.Names, n)
			switch j.tlsSeen[tlsKey{a, n}] {
			case DNSTLSValid:
				valid = true
			case DNSTLSInvalid:
				invalid = true
			}
		}
		if valid || invalid {
			s.TLSValid = &valid
		}
		sort.Strings(s.Names)
		out = append(out, s)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Addr < out[b].Addr })
	return out
}

// tlsCheckPort is the port DNSTLSCheck connects to; tests move it.
var tlsCheckPort uint16 = 443

// DNSTLSCheck returns a TLSCheck for DNSProbeConfig: an HTTPS request to
// addr for name, over a copy of client's transport, so through its proxy
// (give it the trusted path's), within timeout. A nil client or transport
// means http.DefaultTransport, the environment's proxy included; a
// transport that isn't an *http.Transport, skips verification, dials TLS
// itself, or goes through an HTTPS proxy (whose own certificate it would
// check against name) gives DNSTLSUnknown, never a direct check. The
// transport's DialContext must connect to the address it is given. A
// response, whatever its status, is DNSTLSValid; a certificate that
// doesn't verify for name is DNSTLSInvalid; anything else, DNSTLSUnknown.
func DNSTLSCheck(client *http.Client, timeout time.Duration) func(ctx context.Context, addr netip.Addr, name string) DNSTLSResult {
	return func(ctx context.Context, addr netip.Addr, name string) DNSTLSResult {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var rt http.RoundTripper = http.DefaultTransport
		if client != nil && client.Transport != nil {
			rt = client.Transport
		}
		base, ok := rt.(*http.Transport)
		if !ok {
			return DNSTLSUnknown // can't take its proxy, and won't go direct
		}
		if base.TLSClientConfig != nil && base.TLSClientConfig.InsecureSkipVerify {
			return DNSTLSUnknown // it would verify nothing
		}
		if base.DialTLSContext != nil || base.DialTLS != nil {
			return DNSTLSUnknown // its own handshake, which may not verify name
		}
		tr := base.Clone()
		if tr.TLSClientConfig != nil {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		} else {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.ServerName = name
		tr.DisableKeepAlives = true
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+netip.AddrPortFrom(addr, tlsCheckPort).String()+"/", nil)
		if err != nil {
			return DNSTLSUnknown
		}
		req.Host = name
		if tr.Proxy != nil {
			// Through an HTTPS proxy the transport would verify the proxy's
			// certificate against name too, failing before reaching addr.
			if u, err := tr.Proxy(req); err != nil || u != nil && strings.EqualFold(u.Scheme, "https") {
				return DNSTLSUnknown
			}
		}
		// A handshake that verified is the evidence, whatever the HTTP
		// exchange after it does (a server may close or stall on HEAD).
		var verified atomic.Bool // the handshake's goroutine may outlive Do on a timeout
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				if err == nil {
					verified.Store(true)
				}
			},
		}))
		res, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err == nil {
			res.Body.Close()
			return DNSTLSValid
		}
		if verified.Load() {
			return DNSTLSValid
		}
		var verr *tls.CertificateVerificationError
		var herr x509.HostnameError
		var uerr x509.UnknownAuthorityError
		var cerr x509.CertificateInvalidError
		if errors.As(err, &verr) || errors.As(err, &herr) || errors.As(err, &uerr) || errors.As(err, &cerr) {
			return DNSTLSInvalid
		}
		return DNSTLSUnknown
	}
}
