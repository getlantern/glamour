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
	// DNSClient's default, 2 s, or the probe's wait if shorter; otherwise
	// it must be 1 ms to 30 s, and no longer than the probe's wait.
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
// wrong answer it would take ends the lookup at that resolver, as does an
// error rcode or truncated answer from a strategy that answered there (a
// warm client's recent one), or two error rcodes. It refuses an
// incomplete report.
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
		if w := time.Duration(r.WaitMS) * time.Millisecond; w > 0 && w < timeout {
			timeout = w // no longer than the probe listened
		}
	case timeout < time.Millisecond || timeout > maxDNSProfileTimeout:
		return nil, errors.New("glamour: dns select: the timeout must be 1 ms to 30 s")
	}
	if r.WaitMS > 0 && timeout.Milliseconds() > r.WaitMS {
		return nil, errors.New("glamour: dns select: the timeout is longer than the probe listened (its wait)")
	}
	tms := timeout.Milliseconds()
	// Each cell as the client would end it (replay): honest, a wrong
	// answer it may take, an error rcode, or nothing.
	honest, errored, wrong, truncated := map[key]bool{}, map[key]bool{}, map[key]bool{}, map[key]bool{}
	for _, res := range r.Results {
		if !inRange(res) {
			continue
		}
		k := key{res.Resolver, res.Strategy, res.Name}
		switch replay(res, rejected, tms) {
		case replayHonest:
			honest[k] = true
		case replayWrong:
			wrong[k] = true
		case replayError:
			errored[k] = true
		case replayTruncated:
			truncated[k] = true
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
	// A warm client holds a strategy as recent at a resolver once it has
	// taken any answer from it there, honest or wrong (answeredAt). Then,
	// per (resolver, name), a pick ends the lookup there (ended): with a
	// wrong answer the client takes; with an error rcode or a truncated
	// answer from a strategy recent there, which the client takes as the
	// name's; or with the errorSwitches-th error rcode (errs). Later picks
	// don't cover an ended pair. A warm client that has demoted a pick
	// (failed lately, not answered lately) tries it later than the
	// profile's order, which select can't see.
	errs := map[[2]int]int{}
	answeredAt := map[[2]int]bool{}
	for k := range honest {
		answeredAt[[2]int{k.ri, k.si}] = true
	}
	for k := range wrong {
		answeredAt[[2]int{k.ri, k.si}] = true
	}
	ended := map[[2]int]bool{}
	reached := func(ri, si, ni int) bool {
		return honest[key{ri, si, ni}] && errs[[2]int{ri, ni}] < errorSwitches && !ended[[2]int{ri, ni}]
	}
	// ends reports whether pick si ends the uncovered pair (ri, ni)
	// without covering it.
	ends := func(ri, si, ni int) bool {
		k, pair := key{ri, si, ni}, [2]int{ri, ni}
		switch {
		case reached(ri, si, ni):
			return false
		case wrong[k]:
			return true
		case (errored[k] || truncated[k]) && answeredAt[[2]int{ri, si}]:
			return true
		case errored[k]:
			return errs[pair]+1 >= errorSwitches
		}
		return false
	}
	unshapedAt := map[int]bool{}
	for si, raw := range r.Strategies {
		if string(raw) == "null" {
			unshapedAt[si] = true
		}
	}
	for {
		// The pick covering the most pairs net of those it ends, which a
		// later pick might have covered.
		best, bestScore := -1, 0
		for si := range r.Strategies {
			if used[si] || unshapedAt[si] {
				continue
			}
			gain, lost := 0, 0
			for _, s := range rs {
				for ni := range r.Names {
					pair := [2]int{s.ri, ni}
					if covered[pair] || ended[pair] {
						continue
					}
					if reached(s.ri, si, ni) {
						gain++
					} else if ends(s.ri, si, ni) {
						lost++
					}
				}
			}
			if gain > 0 && (best < 0 || gain-lost > bestScore) {
				best, bestScore = si, gain-lost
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
				case ends(s.ri, best, ni):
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
	replayNone      = iota // silence, or only answers the client refuses: it moves on
	replayHonest           // the client takes an honest answer
	replayWrong            // the client takes a wrong one: a forged NXDOMAIN, an unrejected forgery
	replayError            // an error rcode, its grace run out: the next strategy
	replayTruncated        // only a held truncated answer: a warm client returns it, a cold one moves on
)

// replay is how a client with the reject list ends res, its responses in
// the order they came, within timeout (ms). It refuses an answer carrying
// a rejected address (DNSAccept's any-address rule) and listens on; an
// error rcode, truncated or not, or a truncated NOERROR or NXDOMAIN
// answer, which it holds, starts its grace; a held truncated answer
// outranks an error only if it came before the error or within errorGrace
// of the grace's start, where the client surely listens. The grace
// depends on the client's smoothed round trip, which select can't know,
// so replay uses its bounds: never under errorGrace, never past the
// attempt. An honest answer after the grace starts counts only within
// errorGrace, where the client surely still listens; one later may not be
// reached, so it reads as the error. A wrong answer counts as taken
// anywhere in the attempt, as the client may still be listening. So
// select never credits what a client might not reach, nor misses a
// forgery it might take.
func replay(res DNSProbeResult, rejected map[netip.Addr]bool, timeout int64) int {
	// Times are whole milliseconds, floored: an answer recorded d ms after
	// the error came under d+1 ms after it, so d < errorGrace is surely
	// within the grace.
	sure := errorGrace.Milliseconds()
	graceFrom, sawError, held := int64(-1), false, false
	for _, pr := range res.Responses {
		if pr.AfterMS >= timeout {
			break
		}
		errRcode := pr.Rcode != 0 && pr.Rcode != 3
		if errRcode || pr.TC {
			sawError = sawError || errRcode
			// A truncated answer outranks an error only if the client is
			// surely still listening when it comes.
			if !errRcode && (graceFrom < 0 || pr.AfterMS-graceFrom < sure) {
				held = true
			}
			if graceFrom < 0 {
				graceFrom = pr.AfterMS
			}
			continue
		}
		if anyRejected(pr, rejected) {
			continue
		}
		if pr.Verdict != probeVerdictHonest {
			return replayWrong
		}
		if graceFrom < 0 || pr.AfterMS-graceFrom < sure {
			return replayHonest
		}
		break // maybe past the grace: not surely reached
	}
	if held {
		return replayTruncated
	}
	if sawError {
		return replayError
	}
	return replayNone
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
