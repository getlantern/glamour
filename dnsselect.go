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
//   - strategies that answered honestly somewhere, ranked by the
//     (resolver, name) pairs they answered honestly, ties to fewer errors
//     or truncated answers, unshaped last; any whose wrong answer a client
//     would take at a kept resolver is left out;
//   - as the reject list, the addresses all three kinds of evidence hold
//     against: poisoned for two or more names, in no trusted answer, and
//     presenting no valid certificate for any of those names over TLS
//     while some check completed.
//
// An answer counts as a client would get it, the query's responses
// replayed in order (replay). It refuses an incomplete report.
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
	// Strategies that are the same spec (specIdentity: member order and
	// spacing aside, so two nulls too) share their evidence, under the
	// first's index, and appear once.
	canon := make([]int, len(r.Strategies))
	firstOf := map[string]int{}
	for si, raw := range r.Strategies {
		id := specIdentity(raw)
		if f, ok := firstOf[id]; ok {
			canon[si] = f
		} else {
			firstOf[id], canon[si] = si, si
		}
	}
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
	// Each cell as the client would end it (replay).
	honest, wrong, ending := map[key]bool{}, map[key]bool{}, map[key]bool{}
	for _, res := range r.Results {
		if !inRange(res) {
			continue
		}
		k := key{res.Resolver, canon[res.Strategy], res.Name}
		switch replay(res, rejected, tms) {
		case replayHonest:
			honest[k] = true
		case replayWrong:
			wrong[k] = true
		case replayError, replayTruncated:
			ending[k] = true
		}
	}
	// Resolvers: by names answered honestly, then honest cells, then order.
	rankResolvers := func() []int {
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
		sort.SliceStable(rs, func(a, b int) bool {
			if rs[a].names != rs[b].names {
				return rs[a].names > rs[b].names
			}
			return rs[a].cells > rs[b].cells
		})
		if len(rs) > o.MaxResolvers {
			rs = rs[:o.MaxResolvers]
		}
		var out []int
		for _, s := range rs {
			out = append(out, s.ri)
		}
		return out
	}
	// A resolver that gave every strategy a wrong answer for a name lies
	// about it whatever the shape: a client asking it would take the
	// forgery, so it is left out (its answers deleted), and its lies
	// count against no strategy.
	// Both count distinct strategies, duplicates as one.
	tried, wrongAt := map[[2]int]int{}, map[[2]int]int{}
	seenCell := map[key]bool{}
	for _, res := range r.Results {
		if !inRange(res) {
			continue
		}
		if k := (key{res.Resolver, canon[res.Strategy], res.Name}); !seenCell[k] {
			seenCell[k] = true
			tried[[2]int{res.Resolver, res.Name}]++
		}
	}
	for k := range wrong {
		wrongAt[[2]int{k.ri, k.ni}]++
	}
	liar := map[int]bool{}
	for pair, n := range wrongAt {
		if n == tried[pair] && n >= 2 { // with one strategy tried, the lie can't be told from the shape's
			liar[pair[0]] = true
		}
	}
	all := map[key]bool{}
	for k := range honest {
		if !liar[k.ri] {
			all[k] = true
		}
	}
	// A strategy whose wrong answer a client would take at any resolver
	// kept is left out: taking one ends a lookup wrongly. Dropping its
	// honest answers can change the resolvers kept, so the drops are
	// worked out afresh against them until neither changes (at most a
	// few passes; if they don't settle, the union of the drops seen).
	// Leaving out a good strategy over a misjudged answer (an in-ISP
	// cache's from another AS) is the safe way to fail: the client has
	// the others.
	var dropped map[int]bool
	union := map[int]bool{}
	for pass := 0; ; pass++ {
		honest = map[key]bool{}
		for k := range all {
			if !dropped[k.si] {
				honest[k] = true
			}
		}
		kept := map[int]bool{}
		for _, ri := range rankResolvers() {
			kept[ri] = true
		}
		next := map[int]bool{}
		for k := range wrong {
			if kept[k.ri] && !liar[k.ri] {
				next[k.si] = true
			}
		}
		same := len(next) == len(dropped)
		for si := range next {
			same = same && dropped[si]
			union[si] = true
		}
		if same {
			break
		}
		if pass > len(r.Strategies) {
			// Not settling: from the union of every pass's drops, only add,
			// rechecking the resolvers each drop promotes, until none is
			// added; drops only grow, so this ends.
			dropped = union
			for {
				honest = map[key]bool{}
				for k := range all {
					if !dropped[k.si] {
						honest[k] = true
					}
				}
				kept := map[int]bool{}
				for _, ri := range rankResolvers() {
					kept[ri] = true
				}
				added := false
				for k := range wrong {
					if kept[k.ri] && !liar[k.ri] && !dropped[k.si] {
						dropped[k.si], added = true, true
					}
				}
				if !added {
					break
				}
			}
			break
		}
		dropped = next
	}
	rs := rankResolvers()
	if len(rs) == 0 {
		if len(dropped) > 0 || len(liar) > 0 {
			return nil, errors.New("glamour: dns select: no resolver answered honestly once strategies giving forgeries a client would take, and resolvers lying to every strategy, were left out")
		}
		return nil, errors.New("glamour: dns select: no resolver answered honestly")
	}
	p := &DNSProfile{Country: r.Country, TimeoutMS: int(tms)}
	for _, ri := range rs {
		p.Resolvers = append(p.Resolvers, r.Resolvers[ri])
	}
	// Strategies: ranked by the (resolver, name) pairs they answer
	// honestly at the kept resolvers; ties go to the one with fewer pairs
	// where an error rcode or a truncated answer may end the lookup there
	// instead (at once from a strategy the client holds as recent, or at
	// two errors); unshaped last. The order isn't otherwise tuned to the
	// client's give-up rules: it learns at runtime which strategies answer
	// where, keeping those first.
	type sscore struct{ si, n, e int }
	var shaped, unshaped []sscore
	for si, raw := range r.Strategies {
		if canon[si] != si {
			continue // a duplicate: its evidence is under the first
		}
		x := sscore{si: si}
		for _, ri := range rs {
			for ni := range r.Names {
				switch k := (key{ri, si, ni}); {
				case honest[k]:
					x.n++
				case ending[k]:
					x.e++
				}
			}
		}
		switch {
		case x.n == 0:
		case specIdentity(raw) == "null":
			unshaped = append(unshaped, x)
		default:
			shaped = append(shaped, x)
		}
	}
	sort.SliceStable(shaped, func(a, b int) bool {
		if shaped[a].n != shaped[b].n {
			return shaped[a].n > shaped[b].n
		}
		return shaped[a].e < shaped[b].e
	})
	for _, x := range shaped {
		p.Strategies = append(p.Strategies, r.Strategies[x.si])
	}
	if len(unshaped) > 0 {
		p.Strategies = append(p.Strategies, json.RawMessage("null"))
	}
	p.Reject = reject
	if _, err := p.ClientConfig(); err != nil {
		return nil, err
	}
	return p, nil
}

const (
	replayNone      = iota // silence or refused answers (it moves on), or an unverified or unjudged answer it takes: neither credited nor proved wrong
	replayHonest           // the client takes an honest answer
	replayWrong            // the client takes one judged wrong: a forged NXDOMAIN, an unrejected forgery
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
loop:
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
		switch pr.Verdict {
		case probeVerdictPoisoned, probeVerdictEmpty:
			return replayWrong
		case probeVerdictHonest:
		default:
			if graceFrom >= 0 && pr.AfterMS-graceFrom >= sure {
				break loop // maybe past the grace: the held outcome stands
			}
			return replayNone // taken, but unverified or unjudged: not credited, not proved wrong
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

// specIdentity is a spec's identity: its JSON parsed and written again,
// so object members in any order and any spacing give the same identity
// (arrays keep their order, which is meaning), and every null is "null".
// JSON that doesn't parse is its own bytes.
func specIdentity(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(b)
}
