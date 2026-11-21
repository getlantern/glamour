package glamour

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// MasqueradeConfig forwards flows that fail authentication to a real server
// that speaks the spec's outer protocol, and relays its replies, so active
// probes see that server (§5.1). Zero fields take the defaults shown.
type MasqueradeConfig struct {
	// Server is the target, host:port. It is resolved by the server and
	// re-resolved every 5 minutes, never taken from packet contents.
	Server string
	// MaxFlows caps forwarded flows (1024). Each holds one socket.
	MaxFlows int
	// MaxFlowsPerSource caps forwarded flows per source /24 (IPv4) or /56
	// (IPv6) (8).
	MaxFlowsPerSource int
	// Idle and Lifetime end a forwarded flow (30s, 5m).
	Idle, Lifetime time.Duration
	// NewFlowsPerSource and Burst rate-limit new forwarded flows per source
	// prefix (2/s, burst 8).
	NewFlowsPerSource float64
	Burst             int
	// Bandwidth is the forwarded bytes per second in each direction, over
	// all flows (4 Mbit/s; at least 16 KiB/s). It is a deficit budget: a
	// datagram passes whenever the direction isn't in debt and may push it
	// into debt, so the long-run rate is exact, a burst is at most one
	// second's worth plus one datagram, and after a large datagram the
	// direction pauses for at most capWire/Bandwidth.
	Bandwidth int
	// Amplification is k: until a flow proves it can receive at its
	// address, the relay sends it at most k times the bytes it sent (3).
	Amplification int
	// ReplayWindow is how far a new flow's timestamp may be from the
	// server's clock (2m). MaxReplayEntries bounds the replay cache (65536).
	ReplayWindow     time.Duration
	MaxReplayEntries int
	// AllowPrivate permits targets on loopback or private addresses. Tests
	// only.
	AllowPrivate bool
	// Resolve overrides DNS resolution. Tests only.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

func (m *MasqueradeConfig) withDefaults() (MasqueradeConfig, error) {
	c := *m
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&c.MaxFlows, 1024)
	def(&c.MaxFlowsPerSource, 8)
	def(&c.Burst, 8)
	def(&c.Bandwidth, 4_000_000/8)
	def(&c.Amplification, 3)
	def(&c.MaxReplayEntries, 65536)
	if c.ReplayWindow == 0 {
		c.ReplayWindow = 2 * time.Minute
	}
	if c.ReplayWindow < time.Second || c.ReplayWindow > time.Hour {
		return c, errors.New("glamour: masquerade replay window must be 1s–1h")
	}
	if c.Idle == 0 {
		c.Idle = 30 * time.Second
	}
	if c.Lifetime == 0 {
		c.Lifetime = 5 * time.Minute
	}
	if c.NewFlowsPerSource == 0 {
		c.NewFlowsPerSource = 2
	}
	if c.Amplification < 1 || c.Amplification > 3 {
		return c, errors.New("glamour: masquerade amplification must be 1–3")
	}
	if c.MaxFlows < 1 || c.MaxFlows > 65536 || c.MaxFlowsPerSource < 1 {
		return c, errors.New("glamour: masquerade flow limits out of range")
	}
	// Defaults replace only zero values, so a negative one would survive and
	// quietly disable forwarding or admission.
	if c.Bandwidth < minMasqBandwidth {
		return c, fmt.Errorf("glamour: masquerade bandwidth must be at least %d bytes/s", minMasqBandwidth)
	}
	if c.Burst < 1 || c.MaxReplayEntries < 1 || !(c.NewFlowsPerSource > 0) || c.Idle <= 0 || c.Lifetime <= 0 {
		return c, errors.New("glamour: masquerade burst, replay entries, new-flow rate, idle and lifetime must be positive")
	}
	if c.Resolve == nil {
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return c, nil
}

// relayBuf reads one byte past the wire cap, so an oversized target reply
// (no real HTTP/3 site sends one over UDP) is seen and dropped: on Unix by
// its truncated length, on Windows by WSAEMSGSIZE (isOversize). It stays
// small because unauthenticated senders decide how many flows, and so how
// many buffers, exist. Dropping replies over capWire also bounds the debt
// one reply can create.
const relayBuf = capWire + 1

// minMasqBandwidth keeps the pause after one capWire datagram short
// (about 0.12 s).
const minMasqBandwidth = 16 << 10

type masquerade struct {
	cfg      MasqueradeConfig
	replay   *replayCaches
	oversize func(error) bool
	pc       net.PacketConn
	stats    *Stats
	clock    func() int64
	seed     maphash.Seed
	host     string
	port     uint16

	target atomic.Pointer[netip.AddrPort]

	mu        sync.Mutex
	flows     map[netip.AddrPort]*fwdFlow
	perSource map[netip.Prefix]int
	srcRate   [1024]tokenBucket
	toTarget  tokenBucket
	toClient  tokenBucket
	closed    bool
	done      chan struct{}
}

type tokenBucket struct {
	tokens float64
	last   int64
	init   bool
}

// refill adds what has accrued since the last call, capped at burst. A
// clock that steps backwards adds nothing and refilling pauses until it
// passes its previous high again, which is safe because Env.Clock is
// required to be monotonic (the system clock always is).
func (b *tokenBucket) refill(rate, burst float64, now int64) {
	if !b.init {
		b.tokens, b.last, b.init = burst, now, true
		return
	}
	if dt := now - b.last; dt > 0 {
		b.tokens = min(burst, b.tokens+float64(dt)/1e9*rate)
	}
	// Never move last backwards. Callers read the clock before taking the
	// lock, so stamps can arrive out of order; re-baselining on an older one
	// would credit the same interval twice.
	b.last = max(b.last, now)
}

// spend is the byte budget: a datagram of any size passes whenever the
// bucket isn't in deficit, and may drive it negative; the debt is repaid at
// rate. The long-run rate is exactly rate, a burst is at most one second's
// worth plus one datagram, and no datagram is starved for being large.
func (b *tokenBucket) spend(n, rate float64, now int64) bool {
	b.refill(rate, rate, now)
	if b.tokens < 0 {
		return false
	}
	b.tokens -= n
	return true
}

// take is the strict form for counting events (new flows): it never goes
// into debt.
func (b *tokenBucket) take(n, rate, burst float64, now int64) bool {
	b.refill(rate, burst, now)
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

type fwdFlow struct {
	client     netip.AddrPort
	prefix     netip.Prefix
	up         *net.UDPConn
	created    int64
	lastActive atomic.Int64
	fromClient atomic.Int64
	toClient   atomic.Int64
	validated  atomic.Bool

	mu    sync.Mutex
	scids [4][]byte
	nscid int // filled slots
	next  int // next slot to overwrite once full
	// IDs the client chose (its long-header DCIDs and SCIDs). A target can
	// echo one back as a source ID, a QUIC error reply to an Initial does,
	// so seeing it proves nothing about receipt.
	clientIDs [8][]byte
	nclient   int
	// overflow: the client used more IDs than clientIDs holds, so one it
	// chose might have been forgotten. From then on no SCID is trusted and
	// the flow stays under the amplification budget (fail closed).
	overflow bool
}

func newMasquerade(cfg MasqueradeConfig, pc net.PacketConn, stats *Stats, clock func() int64, oversize func(error) bool) (*masquerade, error) {
	c, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(c.Server)
	if err != nil {
		return nil, fmt.Errorf("glamour: masquerade server: %w", err)
	}
	pn, err := net.LookupPort("udp", port)
	if err != nil {
		return nil, fmt.Errorf("glamour: masquerade server port: %w", err)
	}
	if err := checkFileLimit(c.MaxFlows); err != nil {
		return nil, err
	}
	m := &masquerade{
		cfg: c, pc: pc, stats: stats, clock: clock, seed: maphash.MakeSeed(),
		host: host, port: uint16(pn),
		flows: map[netip.AddrPort]*fwdFlow{}, perSource: map[netip.Prefix]int{},
		done: make(chan struct{}),
	}
	m.oversize = oversize
	m.replay = newReplayCaches(int64(c.ReplayWindow), c.MaxReplayEntries)
	if err := m.resolve(); err != nil {
		return nil, err
	}
	go m.refresh()
	return m, nil
}

func (m *masquerade) resolve() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := m.cfg.Resolve(ctx, m.host)
	if err != nil {
		return fmt.Errorf("glamour: resolve masquerade target: %w", err)
	}
	own := localAddrs()
	for _, a := range addrs {
		a = a.Unmap()
		if !m.cfg.AllowPrivate && (!a.IsGlobalUnicast() || a.IsPrivate() || own[a]) {
			continue
		}
		t := netip.AddrPortFrom(a, m.port)
		m.target.Store(&t)
		return nil
	}
	return fmt.Errorf("glamour: masquerade target %q resolves to no public address", m.host)
}

func (m *masquerade) refresh() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			_ = m.resolve() // keep the previous target on failure
		}
	}
}

func localAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

func sourcePrefix(a netip.Addr) netip.Prefix {
	if a.Is4() {
		p, _ := a.Prefix(24)
		return p
	}
	p, _ := a.Prefix(56)
	return p
}

func (m *masquerade) forwarding(ap netip.AddrPort) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flows[ap] != nil
}

// open classifies a new flow as forwarded and sends it its first datagram.
func (m *masquerade) open(ap netip.AddrPort, d []byte, now int64) {
	target := m.target.Load()
	if target == nil {
		return
	}
	pfx := sourcePrefix(ap.Addr())
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	b := &m.srcRate[maphash.Comparable(m.seed, pfx)%uint64(len(m.srcRate))]
	if m.perSource[pfx] >= m.cfg.MaxFlowsPerSource || !b.take(1, m.cfg.NewFlowsPerSource, float64(m.cfg.Burst), now) {
		m.mu.Unlock()
		m.stats.MasqRateDrop.Add(1)
		return
	}
	m.mu.Unlock()

	// Dial before evicting, so a failed dial (EMFILE, say) costs no working
	// flow. The rate token stays spent: it limits dial attempts, which cost
	// a syscall either way.
	up, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(*target))
	if err != nil {
		return
	}
	f := &fwdFlow{client: ap, prefix: pfx, up: up, created: now}
	f.lastActive.Store(now)
	m.mu.Lock()
	if m.closed || m.flows[ap] != nil {
		m.mu.Unlock()
		up.Close()
		return
	}
	if len(m.flows) >= m.cfg.MaxFlows {
		var oldest *fwdFlow
		for _, x := range m.flows {
			if oldest == nil || x.lastActive.Load() < oldest.lastActive.Load() {
				oldest = x
			}
		}
		m.removeLocked(oldest)
		m.stats.MasqEvicted.Add(1)
	}
	m.flows[ap] = f
	m.perSource[pfx]++
	m.mu.Unlock()
	m.stats.MasqFlowOpen.Add(1)
	go m.relay(f)
	m.send(f, d, now)
}

func (m *masquerade) forward(ap netip.AddrPort, d []byte, now int64) {
	m.mu.Lock()
	f := m.flows[ap]
	m.mu.Unlock()
	if f != nil {
		m.send(f, d, now)
	}
}

// send relays a client datagram to the target.
func (m *masquerade) send(f *fwdFlow, d []byte, now int64) {
	f.lastActive.Store(now)
	f.fromClient.Add(int64(len(d)))
	f.recordClientIDs(d)
	if !f.validated.Load() && f.matchesIssuedCID(d) {
		f.validated.Store(true)
		m.stats.MasqValidated.Add(1)
	}
	m.mu.Lock()
	ok := m.toTarget.spend(float64(len(d)), float64(m.cfg.Bandwidth), now)
	m.mu.Unlock()
	if !ok {
		m.stats.MasqBudgetDrop.Add(1)
		return
	}
	if _, err := f.up.Write(d); err == nil {
		m.stats.MasqBytesToTarget.Add(uint64(len(d)))
	}
}

// relay copies the target's replies back to the client, within the
// return-routability byte budget and the bandwidth cap.
func (m *masquerade) relay(f *fwdFlow) {
	defer m.remove(f)
	buf := make([]byte, relayBuf)
	client := net.UDPAddrFromAddrPort(f.client)
	for {
		now := m.clock()
		idleLeft := time.Duration(f.lastActive.Load() + int64(m.cfg.Idle) - now)
		lifeLeft := time.Duration(f.created + int64(m.cfg.Lifetime) - now)
		wait := min(idleLeft, lifeLeft)
		if wait <= 0 {
			return
		}
		f.up.SetReadDeadline(time.Now().Add(wait))
		n, err := f.up.Read(buf)
		if m.oversize(err) {
			m.stats.MasqOversizeDrop.Add(1)
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if n > capWire {
			m.stats.MasqOversizeDrop.Add(1)
			continue
		}
		now = m.clock()
		f.recordIssuedCID(buf[:n])
		if !f.validated.Load() && f.toClient.Load()+int64(n) > int64(m.cfg.Amplification)*f.fromClient.Load() {
			m.stats.MasqBudgetDrop.Add(1)
			continue
		}
		m.mu.Lock()
		ok := m.toClient.spend(float64(n), float64(m.cfg.Bandwidth), now)
		m.mu.Unlock()
		if !ok {
			m.stats.MasqBudgetDrop.Add(1)
			continue
		}
		if _, err := m.pc.WriteTo(buf[:n], client); err == nil {
			f.toClient.Add(int64(n))
			m.stats.MasqBytesToClient.Add(uint64(n))
		}
	}
}

// recordIssuedCID remembers the Source Connection IDs the target puts in
// its long-header replies (RFC 8999's version-independent layout).
//
// Only QUIC v1 and v2 packets count. A Version Negotiation packet (version 0)
// echoes the client's own Destination Connection ID as its Source
// Connection ID, so recording it would let a spoofer pick the ID it later
// "proves" it received.
func (f *fwdFlow) recordIssuedCID(d []byte) {
	if v, ok := longHeaderVersion(d); !ok || (v != quicVersion1 && v != quicVersion2) || len(d) < 7 {
		return
	}
	dl := int(d[5])
	if 6+dl >= len(d) {
		return
	}
	sl := int(d[6+dl])
	if sl == 0 || 7+dl+sl > len(d) {
		return
	}
	scid := d[7+dl : 7+dl+sl]
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.overflow {
		return
	}
	for i := 0; i < f.nclient; i++ {
		if bytes.Equal(f.clientIDs[i], scid) {
			return // the client chose it; the target only echoed it
		}
	}
	for i := 0; i < f.nscid; i++ {
		if bytes.Equal(f.scids[i], scid) {
			return
		}
	}
	f.scids[f.next] = append([]byte(nil), scid...)
	f.next = (f.next + 1) % len(f.scids)
	f.nscid = min(f.nscid+1, len(f.scids))
}

// recordClientIDs remembers the connection IDs a client chose in its
// long-header packets.
func (f *fwdFlow) recordClientIDs(d []byte) {
	if len(d) < 7 || d[0]&0x80 == 0 {
		return
	}
	dl := int(d[5])
	if 6+dl >= len(d) {
		return
	}
	sl := int(d[6+dl])
	f.mu.Lock()
	defer f.mu.Unlock()
	add := func(id []byte) {
		if len(id) == 0 {
			return
		}
		for i := 0; i < f.nclient; i++ {
			if bytes.Equal(f.clientIDs[i], id) {
				return
			}
		}
		if f.nclient == len(f.clientIDs) {
			// Never evict: a forgotten ID could be echoed back and trusted.
			f.overflow = true
			return
		}
		f.clientIDs[f.nclient] = append([]byte(nil), id...)
		f.nclient++
	}
	add(d[6 : 6+dl])
	if 7+dl+sl <= len(d) {
		add(d[7+dl : 7+dl+sl])
	}
}

// matchesIssuedCID reports whether a client datagram is addressed to a
// connection ID the target issued, which proves the client received the
// relayed reply: a spoofer never sees it.
func (f *fwdFlow) matchesIssuedCID(d []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nscid == 0 || len(d) < 2 {
		return false
	}
	var dcid []byte
	long := d[0]&0x80 != 0
	if long {
		if len(d) < 6 || 6+int(d[5]) > len(d) {
			return false
		}
		dcid = d[6 : 6+int(d[5])]
	}
	for i := 0; i < f.nscid; i++ {
		s := f.scids[i]
		if long && bytes.Equal(dcid, s) {
			return true
		}
		if !long && len(d) >= 1+len(s) && bytes.Equal(d[1:1+len(s)], s) {
			return true
		}
	}
	return false
}

func (m *masquerade) remove(f *fwdFlow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(f)
}

func (m *masquerade) removeLocked(f *fwdFlow) {
	if f == nil || m.flows[f.client] != f {
		return
	}
	delete(m.flows, f.client)
	if m.perSource[f.prefix]--; m.perSource[f.prefix] <= 0 {
		delete(m.perSource, f.prefix)
	}
	f.up.Close()
}

func (m *masquerade) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	close(m.done)
	for _, f := range m.flows {
		m.removeLocked(f)
	}
}
