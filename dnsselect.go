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
//     presenting no valid certificate for any of those names over TLS.
func SelectDNSProfile(r *DNSProbeReport, o DNSSelectOptions) (*DNSProfile, error) {
	if o.MaxResolvers <= 0 {
		o.MaxResolvers = 8
	}
	type key struct{ ri, si, ni int }
	honest := map[key]bool{}
	for _, res := range r.Results {
		if res.Verdict == probeVerdictHonest && res.Resolver < len(r.Resolvers) &&
			res.Strategy < len(r.Strategies) && res.Name < len(r.Names) {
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
	unshaped := -1
	for si, raw := range r.Strategies {
		if string(raw) == "null" {
			unshaped = si
		}
	}
	for {
		best, gain := -1, 0
		for si := range r.Strategies {
			if used[si] || si == unshaped {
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
		if used[si] || si == unshaped {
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
	if unshaped >= 0 && func() bool {
		for _, s := range rs {
			for ni := range r.Names {
				if honest[key{s.ri, unshaped, ni}] {
					return true
				}
			}
		}
		return false
	}() {
		p.Strategies = append(p.Strategies, json.RawMessage("null"))
	}
	for _, sus := range r.Suspects {
		if len(sus.Names) < suspectMinNames || sus.InTrusted || sus.TLSValid == nil || *sus.TLSValid {
			continue
		}
		a, err := netip.ParseAddr(sus.Addr)
		if err != nil {
			continue
		}
		p.Reject = append(p.Reject, netip.PrefixFrom(a, a.BitLen()).String())
	}
	if _, err := p.ClientConfig(); err != nil {
		return nil, err
	}
	return p, nil
}
