package glamour

import "sync"

// replayGuard remembers tags so a captured datagram cannot be replayed to
// open a flow: without it, a prober could replay a client's prelude from
// its own address, be served instead of forwarded, and learn the server is
// not the site it masquerades as (§5.1).
//
// A timestamp stays acceptable for 2×window of server time plus two units,
// so tags are kept in two generations at least that long. A full
// generation refuses new tags.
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

// stamp checks d's unix timestamp against the window and returns its tag.
func stamp(c *codec, d []byte, l *layer, now, windowNS int64) (uint64, bool) {
	if l.unixTS < 0 || l.tagField < 0 || len(d) < l.hdrLen {
		return 0, false
	}
	ts := &l.fields[l.unixTS]
	diff := (getField(d, ts) - c.clk.stamp(ts, now)) & ts.mask()
	if diff >= 1<<(ts.bits-1) {
		diff = ts.mask() - diff + 1 // magnitude of a negative difference
	}
	if int64(diff) > windowNS/ts.unitNS {
		return 0, false
	}
	return getField(d, &l.fields[l.tagField]), true
}

func (g *replayGuard) rotateLocked(now int64) {
	// A whole-unit timestamp accepted at both ends of the window stays
	// acceptable for 2×window plus two units; seconds are the coarsest unit.
	if now-g.rotated >= 2*g.windowNS+2e9 {
		g.prev, g.cur, g.rotated = g.cur, make(map[uint64]struct{}, len(g.cur)), now
	}
}

// insert records tag, reporting false if it was already present or the
// current generation is full.
func (g *replayGuard) insert(tag uint64, now int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rotateLocked(now)
	if _, ok := g.cur[tag]; ok {
		return false
	}
	if _, ok := g.prev[tag]; ok {
		return false
	}
	if len(g.cur) >= g.max {
		return false
	}
	g.cur[tag] = struct{}{}
	return true
}

// replayCaches records openers: the flow_start preludes that alone may open
// a flow under masquerade. Other preludes can never admit a flow, so they
// need no record and put no pressure on the cache.
type replayCaches struct {
	windowNS int64
	openers  *replayGuard
}

func newReplayCaches(windowNS int64, max int) *replayCaches {
	return &replayCaches{windowNS: windowNS, openers: newReplayGuard(windowNS, max)}
}

// admit decides whether opener d may open a new flow: fresh, never seen,
// and recorded.
func (r *replayCaches) admit(c *codec, d []byte, l *layer, now int64) bool {
	tag, ok := stamp(c, d, l, now, r.windowNS)
	return ok && r.openers.insert(tag, now)
}

// record notes an opener seen on a flow already served (a spec may send
// several), so it cannot be replayed to open another.
func (r *replayCaches) record(c *codec, d []byte, l *layer, now int64) {
	if tag, ok := stamp(c, d, l, now, r.windowNS); ok {
		r.openers.insert(tag, now)
	}
}
