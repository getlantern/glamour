package glamour

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"
)

// DNSSelectOptions tune SelectDNSProfile.
type DNSSelectOptions struct {
	// MaxResolvers bounds the profile's resolvers. Zero means 8.
	MaxResolvers int
	// Timeout is the client's attempt: answers later than it don't
	// count. The profile records it (TimeoutMS), so ClientConfig gives
	// the client the attempt its strategies were chosen for. Zero means
	// DNSClient's default, 2 s.
	Timeout time.Duration
}

// SelectDNSProfile turns a probe's report into a profile (§17.6):
//   - resolvers that gave an honest answer for some name, the ones that
//     did for the most names first;
//   - shaped strategies picked greedily, each covering the most (resolver,
//     name) pairs no earlier pick answered honestly; then, as fallbacks
//     should the censor learn a shape, every other shaped one that answered
//     honestly somewhere, the most honest first; then unshaped if it
//     answered honestly anywhere;
//   - as the reject list, the addresses all three kinds of evidence hold
//     against: poisoned for two or more names, in no trusted answer, and
//     presenting no valid certificate for any of those names over TLS
//     while some check completed.
//
// A (resolver, strategy, name) counts as answered honestly only if a
// client with that reject list gets the honest answer (replay); one whose
// wrong answer it would take ends the lookup at that resolver, as two
// error rcodes do. It refuses an incomplete report.
func SelectDNSProfile(r *DNSProbeReport, o DNSSelectOptions) (*DNSProfile, error) {
	if r.Incomplete {
		return nil, errors.New("glamour: dns select: the probe was cut short; probe again")
	}
	if o.MaxResolvers <= 0 {
		o.MaxResolvers = 8
	}
	var reject []string
	rejected := map[netip.Addr]bool{}
	for _, sus := range r.Suspects {
		if len(sus.Names) < suspectMinNames || sus.InTrusted || sus.TLSValid == nil || *sus.TLSValid {
			continue
		}
		a, err := netip.ParseAddr(sus.Addr)
		if err != nil {
			continue
		}
		a = a.Unmap()
		rejected[a] = true
		reject = append(reject, netip.PrefixFrom(a, a.BitLen()).String())
	}
	type key struct{ ri, si, ni int }
	inRange := func(res DNSProbeResult) bool {
		return res.Resolver >= 0 && res.Resolver < len(r.Resolvers) &&
			res.Strategy >= 0 && res.Strategy < len(r.Strategies) && res.Name >= 0 && res.Name < len(r.Names)
	}
	timeout := o.Timeout
	switch {
	case timeout == 0:
		timeout = defaultDNSTimeout
	case timeout < time.Millisecond || timeout > maxDNSProfileTimeout:
		return nil, errors.New("glamour: dns select: the timeout must be 1 ms to 30 s")
	}
	tms := timeout.Milliseconds()
	// Each resolver's round trip, as a client learns it: from the answers
	// it takes, honest or not (an injector's fast forgery shortens it too),
	// replayed cold within its attempt, the fastest. An estimate: the
	// client smooths its own, and learns only from the strategies it runs.
	rtt := map[int]int64{}
	for _, res := range r.Results {
		if !inRange(res) {
			continue
		}
		if out, at := replay(res, rejected, firstGrace.Milliseconds(), tms); out == replayHonest || out == replayWrong {
			if old, ok := rtt[res.Resolver]; !ok || at < old {
				rtt[res.Resolver] = at
			}
		}
	}
	// Each cell as the client would end it (replay): honest, a wrong
	// answer it takes, an error rcode, or nothing.
	honest, errored, wrong := map[key]bool{}, map[key]bool{}, map[key]bool{}
	for _, res := range r.Results {
		if !inRange(res) {
			continue
		}
		grace := firstGrace.Milliseconds() // cold: no round trip yet
		if ms, ok := rtt[res.Resolver]; ok {
			grace = 2*ms + errorGrace.Milliseconds() // warm, as DNSClient.attempt
		}
		k := key{res.Resolver, res.Strategy, res.Name}
		switch out, _ := replay(res, rejected, grace, tms); out {
		case replayHonest:
			honest[k] = true
		case replayWrong:
			wrong[k] = true
		case replayError:
			errored[k] = true
		}
	}
	// Resolvers: by names answered honestly, then honest cells, then order.
	type rscore struct{ ri, names, cells int }
	var rs []rscore
	for ri := range r.Resolvers {
		s := rscore{ri: ri}
		for ni := range r.Names {
			any := false
			for si := range r.Strategies {
				if honest[key{ri, si, ni}] {
					any = true
					s.cells++
				}
			}
			if any {
				s.names++
			}
		}
		if s.names > 0 {
			rs = append(rs, s)
		}
	}
	if len(rs) == 0 {
		return nil, errors.New("glamour: dns select: no resolver answered honestly")
	}
	sort.SliceStable(rs, func(a, b int) bool {
		if rs[a].names != rs[b].names {
			return rs[a].names > rs[b].names
		}
		return rs[a].cells > rs[b].cells
	})
	if len(rs) > o.MaxResolvers {
		rs = rs[:o.MaxResolvers]
	}
	p := &DNSProfile{Country: r.Country, TimeoutMS: int(tms)}
	for _, s := range rs {
		p.Resolvers = append(p.Resolvers, r.Resolvers[s.ri])
	}
	// Strategies: a greedy cover of the kept resolvers' (resolver, name)
	// pairs, shaped first.
	covered := map[[2]int]bool{}
	used := map[int]bool{}
	// errs counts, per (resolver, name), the picks that drew an error
	// rcode there: after errorSwitches of them the client gives up on the
	// resolver for that name, so later picks don't cover it; nor do they
	// after a pick whose wrong answer the client takes (ended).
	errs := map[[2]int]int{}
	ended := map[[2]int]bool{}
	reached := func(ri, si, ni int) bool {
		return honest[key{ri, si, ni}] && errs[[2]int{ri, ni}] < errorSwitches && !ended[[2]int{ri, ni}]
	}
	unshapedAt := map[int]bool{}
	for si, raw := range r.Strategies {
		if string(raw) == "null" {
			unshapedAt[si] = true
		}
	}
	for {
		best, gain := -1, 0
		for si := range r.Strategies {
			if used[si] || unshapedAt[si] {
				continue
			}
			g := 0
			for _, s := range rs {
				for ni := range r.Names {
					if !covered[[2]int{s.ri, ni}] && reached(s.ri, si, ni) {
						g++
					}
				}
			}
			if g > gain {
				best, gain = si, g
			}
		}
		if best < 0 {
			break
		}
		used[best] = true
		p.Strategies = append(p.Strategies, r.Strategies[best])
		for _, s := range rs {
			for ni := range r.Names {
				pair := [2]int{s.ri, ni}
				switch {
				case covered[pair] || ended[pair]:
				case reached(s.ri, best, ni):
					covered[pair] = true
				case wrong[key{s.ri, best, ni}]:
					ended[pair] = true
				case errored[key{s.ri, best, ni}]:
					errs[pair]++
				}
			}
		}
	}
	// Then, as fallbacks should the censor learn a shape, every other one
	// that answered honestly somewhere, the most honest first.
	type sscore struct{ si, n int }
	var rest []sscore
	for si := range r.Strategies {
		if used[si] || unshapedAt[si] {
			continue
		}
		n := 0
		for _, s := range rs {
			for ni := range r.Names {
				if honest[key{s.ri, si, ni}] {
					n++
				}
			}
		}
		if n > 0 {
			rest = append(rest, sscore{si, n})
		}
	}
	sort.SliceStable(rest, func(a, b int) bool { return rest[a].n > rest[b].n })
	for _, x := range rest {
		p.Strategies = append(p.Strategies, r.Strategies[x.si])
	}
	if func() bool {
		for si := range unshapedAt {
			for _, s := range rs {
				for ni := range r.Names {
					if honest[key{s.ri, si, ni}] {
						return true
					}
				}
			}
		}
		return false
	}() {
		p.Strategies = append(p.Strategies, json.RawMessage("null"))
	}
	p.Reject = reject
	if _, err := p.ClientConfig(); err != nil {
		return nil, err
	}
	return p, nil
}

const (
	replayNone   = iota // silence, or only answers the client refuses: it moves on
	replayHonest        // the client takes an honest answer
	replayWrong         // the client takes a wrong one: a forged NXDOMAIN, an unrejected forgery
	replayError         // an error rcode, its grace run out: the next strategy
)

// replay is how a client with the reject list ends res, its responses in
// the order they came, as DNSClient.attempt does within timeout (ms): it
// refuses an answer carrying a rejected address (DNSAccept's any-address
// rule) and listens on; an error rcode, truncated or not, or a truncated
// NOERROR or NXDOMAIN answer, which it holds, starts its grace; it takes
// the first other answer, honest or not. Past the grace or the timeout, a
// held truncated answer ends it (the client moves on), else an error
// rcode does.
func replay(res DNSProbeResult, rejected map[netip.Addr]bool, grace, timeout int64) (outcome int, at int64) {
	graceFrom, sawError, held := int64(-1), false, false
	for _, pr := range res.Responses {
		// AfterMS is whole milliseconds, so one at the deadline may be
		// just past it.
		if graceFrom >= 0 && pr.AfterMS >= graceFrom+grace || pr.AfterMS >= timeout {
			break
		}
		errRcode := pr.Rcode != 0 && pr.Rcode != 3
		if errRcode || pr.TC {
			sawError = sawError || errRcode
			held = held || !errRcode
			if graceFrom < 0 {
				graceFrom = pr.AfterMS
			}
			continue
		}
		if anyRejected(pr, rejected) {
			continue
		}
		if pr.Verdict == probeVerdictHonest {
			return replayHonest, pr.AfterMS
		}
		return replayWrong, pr.AfterMS
	}
	if sawError && !held {
		return replayError, 0
	}
	return replayNone, 0
}

// anyRejected reports whether pr carries an address the reject list holds.
func anyRejected(pr DNSProbeResponse, rejected map[netip.Addr]bool) bool {
	for _, s := range pr.Addrs {
		if a, err := netip.ParseAddr(s); err == nil && rejected[a.Unmap()] {
			return true
		}
	}
	return false
}
