package glamour

import "sync"

// replayGuard decides whether the first datagram of a new flow is fresh: its
// unix timestamp lies within the window of the server's clock, and its tag
// has not been seen. Without it, a prober who captured a client's opening
// datagram could replay it from its own address, be served instead of
// forwarded, and learn the server is not the site it masquerades as (§5.1).
//
// A timestamp stays acceptable for 2×window of server time plus two units,
// so tags are kept in two generations at least that long. A full generation refuses new
// tags: under a flood, new flows are forwarded rather than trusted.
type replayGuard struct {
	windowNS int64
	max      int

	mu        sync.Mutex
	cur, prev map[uint64]struct{}
	rotated   int64
}

func newReplayGuard(windowNS int64, max int) *replayGuard {
	return &replayGuard{windowNS: windowNS, max: max, cur: map[uint64]struct{}{}, prev: map[uint64]struct{}{}}
}

func (g *replayGuard) fresh(c *codec, d []byte, l *layer, now int64) bool {
	if l.unixTS < 0 || l.tagField < 0 || len(d) < l.hdrLen {
		return false
	}
	ts := &l.fields[l.unixTS]
	diff := (getField(d, ts) - c.clk.stamp(ts, now)) & ts.mask()
	if diff >= 1<<(ts.bits-1) {
		diff = ts.mask() - diff + 1 // magnitude of a negative difference
	}
	if int64(diff) > g.windowNS/ts.unitNS {
		return false
	}
	tag := getField(d, &l.fields[l.tagField])
	g.mu.Lock()
	defer g.mu.Unlock()
	// A whole-unit timestamp accepted at both ends of the window stays
	// acceptable for 2×window plus two units; seconds are the coarsest unit.
	if now-g.rotated >= 2*g.windowNS+2e9 {
		g.prev, g.cur, g.rotated = g.cur, make(map[uint64]struct{}, len(g.cur)), now
	}
	if _, seen := g.cur[tag]; seen {
		return false
	}
	if _, seen := g.prev[tag]; seen {
		return false
	}
	if len(g.cur) >= g.max {
		return false
	}
	g.cur[tag] = struct{}{}
	return true
}
