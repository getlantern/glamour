package glamour

import (
	"net/netip"
	"time"
)

// Flow is the sans-IO core for one peer: no goroutines and no I/O. The
// adapters (WrapConn, WrapPacketConn) are thin layers over it. A Flow is not
// safe for concurrent use.
type Flow interface {
	// Encode appends the wire datagrams for pkt to out, preludes first.
	Encode(out *Batch, pkt []byte, now int64) error
	// Decode undoes the framing of dgram in place. ok=false means drop.
	// reply, if non-nil, is the single permitted response datagram. Both
	// slices are valid until the next call.
	Decode(dgram []byte, now int64) (payload, reply []byte, ok bool)
	// NextTimer returns the next periodic-injection deadline, or 0.
	NextTimer() int64
	// Tick appends any periodic datagrams due at now.
	Tick(out *Batch, now int64)
}

type preState struct {
	threshold int64 // every_packets: packets until it fires; after_idle_ms: idle ns
	next      int64 // periodic_ms: next deadline
}

type flow struct {
	codec
	role       Role
	rng        *prng
	peer       peerState
	pre        []preState
	rst        []ruleState
	units      uint64 // datagrams QUIC wrote, for nth
	initials   uint64 // client Initials QUIC wrote, for quic.initial nth
	started    bool
	injected   int
	injBytes   int
	lastActive int64
	reasm      *reassembler
	ini        *initialState // allocated on the first Initial, for specs that rewrite Initials
	reasmOut   [capWire]byte
	replyBuf   [capWire]byte
	sc         scratch
	plan       plan
	snap       flowSnapshot
	decodes    uint64 // Decode calls, to tell whether the peer moved on since snap
}

// flowSnapshot is the flow state an Encode changes, saved so a batch the
// socket refused can be undone as a whole: handshake flags, counters,
// prelude triggers and budgets. It is fixed-size, so saving it allocates
// nothing.
type flowSnapshot struct {
	peer     peerState
	started  bool
	injected int
	injBytes int
	pre      [capPreludeRules]preState
	rst      [capRules]ruleState
	units    uint64
	initials uint64
	decodes  uint64
	opened   bool
}

// NewFlow returns a sans-IO flow for one peer. Most callers want WrapConn
// or WrapPacketConn instead.
func (p *Program) NewFlow(e Env) (Flow, error) {
	_, clk := e.clock()
	return p.newFlow(e, clk, false)
}

func (p *Program) newFlow(e Env, clk clock, df bool) (*flow, error) {
	k, err := p.deriveKeys(e.Key)
	if err != nil {
		return nil, err
	}
	seed := seedFrom(e.Seed)
	f := &flow{
		codec: codec{p: p, k: k, clk: clk, df: df, mimic: p.mimic && e.Role == RolePeer},
		role:  e.Role,
		rng:   newPRNG(seed),
		pre:   make([]preState, len(p.preludes)),
		rst:   make([]ruleState, len(p.rules)),
	}
	p.initPeer(&f.peer, f.rng)
	if p.frag != nil {
		f.reasm = newReassembler(p.frag, p.layers[0].fields[p.frag.msgIDField].mask(), capReassemblyClient)
	}
	return f, nil
}

func (f *flow) Encode(out *Batch, pkt []byte, now int64) error {
	f.save()
	n0, pending0, next0 := len(out.d), out.pending, out.next
	if err := f.encode(out, pkt, now); err != nil {
		// Leave no trace: the caller may retry, and external callers have
		// no way to undo a half-applied encode themselves.
		f.unsent()
		out.d, out.pending, out.next = out.d[:n0], pending0, next0
		return err
	}
	return nil
}

func (f *flow) encode(out *Batch, pkt []byte, now int64) error {
	f.lastActive = now
	first, idleNS := !f.started, now-f.peer.lastSend
	if f.role == RoleClient {
		// flow_start rules go first, so a masquerading server sees the
		// opener before any other prelude, and no other rule can spend the
		// budget the opener needs.
		for _, i := range f.p.preludeOrder {
			pr := f.p.preludes[i]
			st := &f.pre[i]
			fire := false
			switch pr.trig {
			case tFlowStart:
				fire = !f.started
			case tClientHello:
				fire = mayCarryClientHello(pkt)
			case tEvery:
				if st.threshold <= 0 {
					st.threshold = pr.every.sample(f.rng, f.peer.seed)
				}
				if st.threshold--; st.threshold <= 0 {
					fire = true
				}
			case tIdle:
				if st.threshold == 0 {
					st.threshold = pr.idle.sample(f.rng, f.peer.seed) * 1e6
				}
				if f.started && now-f.peer.lastSend >= st.threshold {
					fire, st.threshold = true, 0
				}
			case tPeriodic:
				if st.next == 0 || st.next < now-pr.whileActiveNS {
					st.next = now + pr.periodic.sample(f.rng, f.peer.seed)*1e6
				}
			}
			if fire {
				f.inject(out, pr, pkt, now)
			}
		}
	}
	f.started = true
	f.peer.lastSend = now
	if f.role == RoleClient {
		switch {
		case f.p.init != nil:
			pkt = f.rewriteInitial(out, pkt)
		case len(f.p.initRules) > 0:
			pkt = f.ruleInitial(out, pkt)
		}
	}
	var err error
	if len(f.p.rules) > 0 && f.role == RoleClient {
		if r := f.matchRule(pkt, first, idleNS); r != nil {
			f.snap.opened, err = f.runRule(out, r, pkt, true, now)
			return err
		}
	}
	f.snap.opened, err = f.encodeData(out, pkt, &f.peer, f.rng, now, &f.sc)
	return err
}

// unsent tells the flow none of its last batch was sent, so everything that
// Encode did (handshake, preludes, budgets, counters) is undone and repeated
// on the next write. Call it only when no datagram left: sent datagrams
// spend their counters for good, and a batch that left only in part is
// treated like packet loss, which specs survive through adopt_on.
func (f *flow) unsent() {
	s := &f.snap
	f.started, f.injected, f.injBytes = s.started, s.injected, s.injBytes
	copy(f.pre, s.pre[:])
	copy(f.rst, s.rst[:])
	f.units, f.initials = s.units, s.initials
	if f.decodes == s.decodes {
		f.peer = s.peer
	} else if s.opened {
		// A datagram from the peer arrived meanwhile; keep what it taught us.
		unopen(&f.peer)
	}
}

func (f *flow) save() {
	f.snap = flowSnapshot{peer: f.peer, started: f.started, injected: f.injected, injBytes: f.injBytes, units: f.units, initials: f.initials, decodes: f.decodes}
	copy(f.snap.pre[:], f.pre)
	copy(f.snap.rst[:], f.rst)
}

// inject appends one trigger's prelude datagrams, within the per-flow
// budget.
func (f *flow) inject(out *Batch, pr *prelude, next []byte, now int64) {
	n := pr.count.sample(f.rng, f.peer.seed)
	for j := int64(0); j < n; j++ {
		if f.injected >= f.p.lim.perFlow {
			return
		}
		b := out.buf()
		sz := pr.generate(b, f, next, now)
		if sz == 0 || f.injBytes+sz > f.p.lim.bytesPerFlow {
			return
		}
		f.injected++
		f.injBytes += sz
		out.push(b[:sz])
		if pr.gap != nil {
			out.pending = time.Duration(pr.gap.sample(f.rng, f.peer.seed)) * time.Millisecond
		}
	}
}

func (f *flow) Tick(out *Batch, now int64) {
	if f.role != RoleClient {
		return
	}
	for i, pr := range f.p.preludes {
		st := &f.pre[i]
		if pr.trig != tPeriodic || st.next == 0 || now < st.next {
			continue
		}
		if now-f.lastActive <= pr.whileActiveNS {
			f.inject(out, pr, nil, now)
		}
		st.next = now + pr.periodic.sample(f.rng, f.peer.seed)*1e6
	}
	for i, r := range f.p.rules {
		st := &f.rst[i]
		if !r.timer || st.next == 0 || now < st.next {
			continue
		}
		if now-f.lastActive <= r.whileActiveNS && (r.p == nil || int64(f.rng.Uint64()%100) < r.p.sample(f.rng, f.peer.seed)) {
			f.runRule(out, r, nil, false, now)
		}
		st.next = now + r.periodic.sample(f.rng, f.peer.seed)*1e6
	}
	out.pending = 0
}

func (f *flow) NextTimer() int64 {
	var next int64
	for i, pr := range f.p.preludes {
		st := &f.pre[i]
		if pr.trig != tPeriodic || st.next == 0 || st.next > f.lastActive+pr.whileActiveNS {
			continue
		}
		if next == 0 || st.next < next {
			next = st.next
		}
	}
	for i, r := range f.p.rules {
		st := &f.rst[i]
		if !r.timer || st.next == 0 || st.next > f.lastActive+r.whileActiveNS {
			continue
		}
		if next == 0 || st.next < next {
			next = st.next
		}
	}
	return next
}

func (f *flow) Decode(d []byte, now int64) ([]byte, []byte, bool) {
	var dec decoded
	if f.parse(d, &dec, &f.sc) != dropNone {
		return nil, nil, false
	}
	f.decodes++
	f.lastActive = now
	f.peer.lastSeen = now
	rep, ok := f.update(&dec, &f.peer, f.role, f.p.wireTagged(), now)
	if !ok {
		return nil, nil, false
	}
	var reply []byte
	if rep >= 0 {
		reply = f.replyBuf[:f.encodeControl(f.replyBuf[:], rep, &f.peer, f.rng, now, &f.sc)]
	}
	if dec.control {
		return nil, reply, false
	}
	if dec.frag {
		n := f.reasm.add(netip.AddrPort{}, &dec, now, f.reasmOut[:])
		if n <= 0 {
			return nil, reply, false
		}
		return f.reasmOut[:n], reply, true
	}
	return dec.payload, reply, true
}

func (p *Program) hasPeriodic() bool {
	for _, pr := range p.preludes {
		if pr.trig == tPeriodic {
			return true
		}
	}
	for _, r := range p.rules {
		if r.timer {
			return true
		}
	}
	return false
}

func (p *Program) wireTagged() bool { return len(p.layers) > 0 && p.wire().tagField >= 0 }
