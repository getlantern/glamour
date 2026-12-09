package glamour

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
)

// DNSSelectOptions tune SelectDNSProfile.
type DNSSelectOptions struct {
	// MaxResolvers bounds the profile's resolvers. Zero means 8.
	MaxResolvers int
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
// client with that reject list gets the honest answer: one an unrejected
// injected answer came ahead of doesn't. It refuses an incomplete report.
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
	honest := map[key]bool{}
	for _, res := range r.Results {
		if res.Verdict == probeVerdictHonest && res.Resolver >= 0 && res.Resolver < len(r.Resolvers) &&
			res.Strategy >= 0 && res.Strategy < len(r.Strategies) && res.Name >= 0 && res.Name < len(r.Names) &&
			refusedFirst(res, rejected) {
			honest[key{res.Resolver, res.Strategy, res.Name}] = true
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
	p := &DNSProfile{Country: r.Country}
	for _, s := range rs {
		p.Resolvers = append(p.Resolvers, r.Resolvers[s.ri])
	}
	// Strategies: a greedy cover of the kept resolvers' (resolver, name)
	// pairs, shaped first.
	covered := map[[2]int]bool{}
	used := map[int]bool{}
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
					if !covered[[2]int{s.ri, ni}] && honest[key{s.ri, si, ni}] {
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
				if honest[key{s.ri, best, ni}] {
					covered[[2]int{s.ri, ni}] = true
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

// refusedFirst reports whether a client with the profile's reject list
// reaches res's honest answer: everything before it carried addresses,
// all of them rejected, or was an error rcode or a truncated answer, after
// the first of which the client listens only for its grace (firstGrace,
// as a cold client has no round trip yet). An injected NXDOMAIN, empty
// answer or unrejected address ahead of it is the answer the client would
// take.
func refusedFirst(res DNSProbeResult, rejected map[netip.Addr]bool) bool {
	if !res.Injected {
		return true
	}
	graceFrom := int64(-1)
	for _, pr := range res.Responses {
		if pr.Verdict == probeVerdictHonest {
			return graceFrom < 0 || pr.AfterMS <= graceFrom+firstGrace.Milliseconds()
		}
		if pr.TC || pr.Rcode != 0 && pr.Rcode != 3 {
			if graceFrom < 0 {
				graceFrom = pr.AfterMS
			}
			continue
		}
		if len(pr.Addrs) == 0 {
			return false
		}
		for _, s := range pr.Addrs {
			a, err := netip.ParseAddr(s)
			if err != nil || !rejected[a.Unmap()] {
				return false
			}
		}
	}
	return false
}
