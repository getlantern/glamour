package glamour

import (
	"errors"
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// ServerLimits configures a server or P2P socket.
type ServerLimits struct {
	// MaxPeers caps the peer table; 0 means 4096, and at most 65536.
	MaxPeers int
	// PeerIdle is how long a served flow may stay silent before its next
	// datagram is classified afresh; 0 means 5 minutes.
	PeerIdle time.Duration
	// Mimic answers structurally valid but unauthenticated handshakes, as a
	// real uTP stack would, for specs whose unauthenticated_replies is
	// "mimic". RolePeer always mimics such specs (§5.1).
	Mimic bool
	// Masquerade forwards unauthenticated flows to a real server (§5.1).
	Masquerade *MasqueradeConfig
}

// Stats are the server counters (§14). Fields are updated atomically.
type Stats struct {
	OK, Malformed, TagFail, Evicted, ReassemblyDrop atomic.Uint64
	Preludes                                        atomic.Uint64
	Replies, RepliesRateLimited                     atomic.Uint64
	PeersActive                                     atomic.Int64

	MasqFlowOpen, MasqEvicted, MasqBudgetDrop, MasqRateDrop, MasqValidated atomic.Uint64
	MasqBytesToTarget, MasqBytesToClient                                   atomic.Uint64
	// MasqOversizeDrop counts target replies over the wire cap, dropped
	// regardless of budget.
	MasqOversizeDrop atomic.Uint64
	// InitialsNormalized counts client Initials whose engine-class
	// operations (fake ACK, decoy CRYPTO, reserved bits) were undone
	// before QUIC saw them (§3.4).
	InitialsNormalized atomic.Uint64
}

const nShards = 16

type shard struct {
	mu    sync.Mutex
	peers map[netip.AddrPort]*peerState
	rng   *prng
	max   int
	sc    scratch
	// gone holds recently evicted peers' addresses, so an authenticated
	// datagram from one is served again rather than forwarded (§5.1).
	gone map[netip.AddrPort]int64
}

// PacketConn is a shaped server or P2P socket serving many peers. Like Conn
// it does not implement syscall.Conn (§9.2).
type PacketConn struct {
	pc     net.PacketConn
	codec  codec
	clock  func() int64
	role   Role
	idleNS int64
	df     bool

	shards [nShards]shard
	seed   maphash.Seed

	reasmMu  sync.Mutex
	reasm    *reassembler
	reasmOut [capWire]byte

	rmu  sync.Mutex
	rbuf []byte
	obuf []byte // original bytes of a datagram that may be forwarded
	rsc  scratch
	norm *initialState // for specs with engine Initial operations, from initial or rules; allocated on the first Initial

	replies replyLimiter
	batches sync.Pool
	// Read-error classifiers, copied at construction (tests swap the
	// package defaults).
	oversize func(error) bool
	masq     *masquerade
	stats    Stats
}

// WrapPacketConn shapes a socket that serves many peers: a server
// (RoleServer) or a P2P end (RolePeer). If pc is a *net.UDPConn, Don't
// Fragment is set on it.
func (p *Program) WrapPacketConn(pc net.PacketConn, e Env, l ServerLimits) (*PacketConn, error) {
	if e.Role == RoleClient {
		e.Role = RoleServer
	}
	if l.Masquerade != nil && !p.masq {
		return nil, errors.New("glamour: this spec cannot be used with masquerade (it needs outer quic, class engine, and a tag on every datagram and prelude)")
	}
	maxPeers := l.MaxPeers
	if maxPeers == 0 {
		maxPeers = defaultPeers
	}
	if maxPeers < nShards || maxPeers > maxPeersLimit {
		return nil, errors.New("glamour: MaxPeers must be 16–65536")
	}
	idle := l.PeerIdle
	if idle == 0 {
		idle = 5 * time.Minute
	}
	k, err := p.deriveKeys(e.Key)
	if err != nil {
		return nil, err
	}
	clockFn, clk := e.clock()
	c := &PacketConn{
		pc: pc, clock: clockFn, role: e.Role, idleNS: int64(idle),
		codec:    codec{p: p, k: k, clk: clk, mimic: p.mimic && (e.Role == RolePeer || l.Mimic)},
		seed:     maphash.MakeSeed(),
		rbuf:     make([]byte, capWire+1, capWire+17), // room for the CTR fast path's scratch tag
		oversize: isOversize,
		obuf:     make([]byte, capWire),
	}
	if uc, ok := pc.(*net.UDPConn); ok && p.HasFraming() {
		c.df = SetDontFragment(uc)
	}
	c.codec.df = c.df
	root := newPRNG(seedFrom(e.Seed))
	for i := range c.shards {
		c.shards[i] = shard{peers: map[netip.AddrPort]*peerState{}, rng: root.child(), max: maxPeers / nShards, gone: map[netip.AddrPort]int64{}}
	}
	if p.frag != nil {
		c.reasm = newReassembler(p.frag, p.layers[0].fields[p.frag.msgIDField].mask(), capReassemblyServer)
	}
	c.batches.New = func() any { return new(Batch) }
	if l.Masquerade != nil {
		m, err := newMasquerade(*l.Masquerade, pc, &c.stats, clockFn, c.oversize)
		if err != nil {
			return nil, err
		}
		c.masq = m
	}
	return c, nil
}

// Stats returns the live counters.
func (c *PacketConn) Stats() *Stats { return &c.stats }

// DontFragment reports whether the socket drops oversized datagrams.
func (c *PacketConn) DontFragment() bool { return c.df }

func toAddrPort(a net.Addr) (netip.AddrPort, bool) {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	if a == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), err == nil
}

func (c *PacketConn) shard(ap netip.AddrPort) *shard {
	return &c.shards[maphash.Comparable(c.seed, ap)%nShards]
}

// peer returns the state for ap, creating it (and evicting the least
// recently used peer of a full shard) if needed. The shard lock is held.
func (c *PacketConn) peerLocked(s *shard, ap netip.AddrPort, now int64) *peerState {
	ps := s.peers[ap]
	if ps != nil && now-max(ps.lastSeen, ps.lastSend) <= c.idleNS {
		return ps
	}
	// The peer is new or starting over: partial messages from before belong
	// to a flow that no longer exists.
	c.dropReassembly(ap)
	if ps == nil {
		if len(s.peers) >= s.max {
			var oldest netip.AddrPort
			var at int64
			first := true
			for a, x := range s.peers {
				t := max(x.lastSeen, x.lastSend)
				if first || t < at {
					oldest, at, first = a, t, false
				}
			}
			delete(s.peers, oldest)
			c.rememberGone(s, oldest, now)
			c.dropReassembly(oldest)
			c.stats.Evicted.Add(1)
			c.stats.PeersActive.Add(-1)
		}
		ps = new(peerState)
		s.peers[ap] = ps
		c.stats.PeersActive.Add(1)
	}
	c.codec.p.initPeer(ps, s.rng)
	ps.lastSeen = now
	return ps
}

// ReadFrom returns the next data payload, answering handshakes and
// consuming control messages, preludes and forwarded flows.
func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	p := c.codec.p
	if !p.HasFraming() {
		return c.readPassthrough(b)
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		n, addr, err := c.pc.ReadFrom(c.rbuf)
		if c.oversize(err) {
			c.stats.Malformed.Add(1) // one oversized datagram must not end the read loop
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		ap, ok := toAddrPort(addr)
		if !ok || n > capWire {
			c.stats.Malformed.Add(1)
			continue
		}
		now := c.clock()
		d := c.rbuf[:n]
		if c.masq != nil {
			if c.masq.forwarding(ap) {
				c.masq.forward(ap, d, now)
				continue
			}
			copy(c.obuf, d)
		}
		var dec decoded
		reason := c.codec.parse(d, &dec, &c.rsc)
		s := c.shard(ap)
		s.mu.Lock()
		ps := s.peers[ap]
		known := ps != nil && now-max(ps.lastSeen, ps.lastSend) <= c.idleNS
		if reason != dropNone {
			s.mu.Unlock()
			if pr := c.matchPrelude(c.originalOf(d, n)); pr != nil {
				if !known {
					c.stats.Preludes.Add(1)
				}
				if c.masq == nil {
					continue
				}
				// Only a flow_start prelude (an opener) can open a flow, and the
				// compiler guarantees openers can't be mistaken for other
				// preludes on the wire. Every opener is recorded, including
				// extra ones on a served flow, so none can be replayed; other
				// preludes never admit a flow and need no record.
				if pr.trig != tFlowStart {
					if !known {
						c.masq.open(ap, c.obuf[:n], now)
					}
					continue
				}
				if known {
					c.masq.replay.record(&c.codec, c.obuf[:n], pr.tmpl, now)
					continue
				}
				if !c.masq.replay.admit(&c.codec, c.obuf[:n], pr.tmpl, now) {
					c.masq.open(ap, c.obuf[:n], now)
					continue
				}
				s.mu.Lock()
				c.peerLocked(s, ap, now)
				s.mu.Unlock()
				continue
			}
			if !known && c.masq != nil {
				c.masq.open(ap, c.obuf[:n], now)
				continue
			}
			if reason == dropTag {
				c.stats.TagFail.Add(1)
			} else {
				c.stats.Malformed.Add(1)
			}
			continue
		}
		if !known && c.masq != nil && !c.servedBefore(s, ap, ps, now) {
			// Under masquerade only a fresh opener prelude opens a flow. A
			// framed datagram from an unknown address could be a replay of
			// any packet a client sent, whose tag was never recorded.
			s.mu.Unlock()
			c.masq.open(ap, c.obuf[:n], now)
			continue
		}
		ps = c.peerLocked(s, ap, now)
		ps.lastSeen = now
		rep, ok := c.codec.update(&dec, ps, c.role, p.wireTagged(), now)
		var reply [capWire]byte
		m := 0
		if ok && rep >= 0 {
			m = c.codec.encodeControl(reply[:], rep, ps, s.rng, now, &s.sc)
		}
		s.mu.Unlock()
		if m > 0 {
			if m <= n && c.replies.allow(c.seed, ap.Addr(), now) {
				c.pc.WriteTo(reply[:m], addr)
				c.stats.Replies.Add(1)
			} else {
				c.stats.RepliesRateLimited.Add(1)
			}
		}
		if !ok {
			c.stats.Malformed.Add(1)
			continue
		}
		c.stats.OK.Add(1)
		if dec.control {
			continue
		}
		payload := dec.payload
		if dec.frag {
			c.reasmMu.Lock()
			k := c.reasm.add(ap, &dec, now, c.reasmOut[:])
			if k < 0 {
				c.stats.ReassemblyDrop.Add(1)
			}
			if k <= 0 {
				c.reasmMu.Unlock()
				continue
			}
			nn := copy(b, c.reasmOut[:k])
			c.reasmMu.Unlock()
			if nn < k {
				continue
			}
			return k, addr, nil
		}
		if len(payload) > len(b) {
			continue
		}
		return copy(b, payload), addr, nil
	}
}

func (c *PacketConn) originalOf(d []byte, n int) []byte {
	if c.masq != nil {
		return c.obuf[:n]
	}
	return d
}

// matchPrelude returns the tagged prelude rule d came from, if any.
func (c *PacketConn) matchPrelude(d []byte) *prelude {
	for _, pr := range c.codec.p.preludes {
		if pr.tagged() && pr.matchTemplate(d, c.codec.k) {
			return pr
		}
	}
	for _, pr := range c.codec.p.ruleInjects {
		if pr.tagged() && pr.matchTemplate(d, c.codec.k) {
			return pr
		}
	}
	return nil
}

// readPassthrough serves client_only specs: datagrams go to QUIC untouched,
// and anything before the first Initial on a new flow counts as a prelude.
// Long-header datagrams of a version other than QUIC v1 or v2 are dropped:
// quic-go would answer them with Version Negotiation, which is the reply a
// stock server gives to quicprelude's invalid Initials (§4.2).
func (c *PacketConn) readPassthrough(b []byte) (int, net.Addr, error) {
	var n int
	var addr net.Addr
	var err error
	for {
		n, addr, err = c.pc.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		if v, ok := longHeaderVersion(b[:n]); ok && v != quicVersion1 && v != quicVersion2 {
			c.stats.Preludes.Add(1)
			continue
		}
		break
	}
	if c.codec.p.normalizes() && n > 0 && b[0]&0x80 != 0 {
		c.rmu.Lock()
		if c.norm == nil {
			c.norm = new(initialState)
			if c.codec.p.needsKey {
				c.norm.tagK = c.codec.k // to check decoys' tags
			}
		}
		if c.norm.normalize(b[:n]) {
			c.stats.InitialsNormalized.Add(1)
		}
		c.rmu.Unlock()
	}
	if ap, ok := toAddrPort(addr); ok {
		now := c.clock()
		s := c.shard(ap)
		s.mu.Lock()
		ps := c.peerLocked(s, ap, now)
		ps.lastSeen = now
		if ps.flags&pEstablished == 0 {
			if v, ok := longHeaderVersion(b[:n]); ok && n >= minInitialLength {
				if it, _, known := packetTypes(v); known && longPacketType(b[0]) == it {
					ps.flags |= pEstablished
				}
			}
			if ps.flags&pEstablished == 0 {
				c.stats.Preludes.Add(1)
			}
		}
		s.mu.Unlock()
	}
	return n, addr, nil
}

// WriteTo frames b for addr. The first datagram to a peer that hasn't
// opened toward us is preceded by the spec's handshake messages.
func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ap, ok := toAddrPort(addr)
	if !ok {
		return 0, errors.New("glamour: unsupported address")
	}
	if !c.codec.p.HasFraming() {
		return c.pc.WriteTo(b, addr)
	}
	now := c.clock()
	batch := c.batches.Get().(*Batch)
	defer c.batches.Put(batch)
	batch.Reset()
	s := c.shard(ap)
	s.mu.Lock()
	ps := c.peerLocked(s, ap, now)
	saved := *ps
	ps.lastSend = now
	opened, err := c.codec.encodeData(batch, b, ps, s.rng, now, &s.sc)
	if err != nil {
		*ps = saved // nothing was sent
		s.mu.Unlock()
		return 0, err
	}
	if opened {
		// The opening batch goes out under the shard lock, once per peer, so
		// a concurrent write to the same peer cannot overtake the handshake,
		// and a handshake the socket refused is sent again next time.
		defer s.mu.Unlock()
		if sent, err := c.send(batch, addr); err != nil {
			// The lock was held throughout, so nothing else changed the peer.
			// Restore it only if nothing left: sent datagrams spent their
			// counters, and rewinding them would reuse a nonce.
			if sent == 0 {
				*ps = saved
			}
			return 0, err
		}
		return len(b), nil
	}
	s.mu.Unlock()
	if _, err := c.send(batch, addr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *PacketConn) send(batch *Batch, addr net.Addr) (int, error) {
	for i, d := range batch.d {
		if _, err := c.pc.WriteTo(d.B, addr); err != nil {
			return i, err
		}
	}
	return len(batch.d), nil
}

// servedBefore reports whether ap was served recently: its peer entry went
// stale, or it was evicted from a full shard. An authenticated datagram from
// such an address is served again. That cannot help a prober, since one
// spoofing ap's address sends any replies to the real client, not itself.
// The shard lock is held.
//
// Both cases are time-limited: an address is re-admitted only within one
// more idle period, so a tuple a NAT has long since handed to someone else
// is not trusted.
func (c *PacketConn) servedBefore(s *shard, ap netip.AddrPort, ps *peerState, now int64) bool {
	if ps != nil {
		return now-max(ps.lastSeen, ps.lastSend) <= 2*c.idleNS
	}
	at, ok := s.gone[ap]
	if ok {
		delete(s.gone, ap)
	}
	return ok && now-at <= c.idleNS
}

func (c *PacketConn) rememberGone(s *shard, ap netip.AddrPort, now int64) {
	if c.masq == nil {
		return
	}
	if len(s.gone) >= max(4*s.max, 64) {
		for a := range s.gone {
			delete(s.gone, a)
			break
		}
	}
	s.gone[ap] = now
}

func (c *PacketConn) dropReassembly(ap netip.AddrPort) {
	if c.reasm == nil {
		return
	}
	c.reasmMu.Lock()
	c.reasm.dropPeer(ap)
	c.reasmMu.Unlock()
}

func (c *PacketConn) Close() error {
	if c.masq != nil {
		c.masq.close()
	}
	return c.pc.Close()
}

func (c *PacketConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *PacketConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

// replyLimiter bounds replies per source IP (10/s) in fixed memory: source
// addresses hash into a bucket array, and colliding sources share a budget.
type replyLimiter struct {
	mu      sync.Mutex
	buckets [4096]struct {
		tokens float32
		last   int64
		init   bool
	}
}

func (r *replyLimiter) allow(seed maphash.Seed, a netip.Addr, now int64) bool {
	i := maphash.Comparable(seed, a) % uint64(len(r.buckets))
	r.mu.Lock()
	defer r.mu.Unlock()
	b := &r.buckets[i]
	// As tokenBucket.refill: an explicit start, and a clock that steps back
	// adds nothing rather than refilling or draining.
	if !b.init {
		b.tokens, b.last, b.init = replyRatePerSec, now, true
	} else if dt := now - b.last; dt > 0 {
		b.tokens = min(replyRatePerSec, b.tokens+float32(dt)/1e9*replyRatePerSec)
	}
	b.last = max(b.last, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
