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
	started    bool
	injected   int
	injBytes   int
	lastActive int64
	reasm      *reassembler
	reasmOut   [capWire]byte
	replyBuf   [capWire]byte
	sc         scratch
	opened     bool
	firstBatch bool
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
	}
	p.initPeer(&f.peer, f.rng)
	if p.frag != nil {
		f.reasm = newReassembler(p.frag, p.layers[0].fields[p.frag.msgIDField].mask(), capReassemblyClient)
	}
	return f, nil
}

func (f *flow) Encode(out *Batch, pkt []byte, now int64) error {
	f.lastActive = now
	if f.role == RoleClient {
		for i, pr := range f.p.preludes {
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
	f.firstBatch = !f.started
	f.started = true
	f.peer.lastSend = now
	var err error
	f.opened, err = f.encodeData(out, pkt, &f.peer, f.rng, now, &f.sc)
	return err
}

// unsent tells the flow its last batch was not sent, so a handshake it
// opened is sent again on the next write.
func (f *flow) unsent() {
	if f.opened {
		unopen(&f.peer)
		f.opened = false
	}
	if f.firstBatch {
		// The flow_start preludes never left either; send them again.
		f.started, f.firstBatch = false, false
	}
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
	return next
}

func (f *flow) Decode(d []byte, now int64) ([]byte, []byte, bool) {
	var dec decoded
	if f.parse(d, &dec, &f.sc) != dropNone {
		return nil, nil, false
	}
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

func (p *Program) wireTagged() bool { return len(p.layers) > 0 && p.wire().tagField >= 0 }
