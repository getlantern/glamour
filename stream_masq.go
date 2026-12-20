package glamour

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// streamSpliceDialTimeout bounds a splice's dial to its upstream.
const streamSpliceDialTimeout = 5 * time.Second

// DialMasqueradeConfig configures a DialMasquerade.
type DialMasqueradeConfig struct {
	// Upstreams are the real services, host:port. Each peer goes to one
	// of them, chosen by its IPv4 address or its IPv6 /64.
	Upstreams []string
	// Seed keys the choice; empty draws one, so the choice changes when the
	// process restarts. Set it to keep each peer on its upstream across
	// restarts.
	Seed []byte
	// Dial overrides the dialer, for tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// WrapUpstream, if set, is the supported way for the masquerade's
	// owner to track the upstream connections and close them, as on
	// shutdown. The splice calls it on each upstream connection it dials,
	// once the dial succeeds and before it relays anything, and uses the
	// connection it returns throughout: for every read, write, half-close
	// and close. Closing that connection from outside ends a splice that
	// waits on the upstream, even a silent one. A splice whose upstream
	// has already ended waits on the peer's connection instead, so to end
	// every splice the owner closes the accepted connection as well. The
	// splice still closes the upstream when it ends, as before, so its
	// Close may run more than once.
	//
	// The splice passes a clean end of stream on as a half-close, through
	// CloseWrite. If the returned connection has no CloseWrite but the
	// upstream does, the splice half-closes the upstream directly; a
	// wrapper that has CloseWrite must pass it on. The splice relays a
	// wrapped upstream through its Read and Write only, never a ReadFrom
	// or WriteTo it has, as from an embedded *net.TCPConn, so a wrapper
	// sees every relayed byte. Returning nil fails the splice and closes
	// both connections.
	WrapUpstream func(net.Conn) net.Conn
}

// DialMasquerade splices over an ordinary connection to an upstream
// (§18.6.1), the same one for every connection from a source address, so
// a prober sees one node across connections. It runs anywhere,
// unprivileged, and leaves every tell §18.6 lists: the node reports the
// server's address, not the prober's, every reply carries the extra hop,
// and the server's address is no node gossip knows.
type DialMasquerade struct {
	ups  []string
	seed []byte
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	wrap func(net.Conn) net.Conn
}

// NewDialMasquerade returns a DialMasquerade.
func NewDialMasquerade(cfg DialMasqueradeConfig) (*DialMasquerade, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("glamour: a dial masquerade needs an upstream")
	}
	for _, u := range cfg.Upstreams {
		if _, _, err := net.SplitHostPort(u); err != nil {
			return nil, fmt.Errorf("glamour: dial masquerade upstream %q: %w", u, err)
		}
	}
	m := &DialMasquerade{ups: append([]string(nil), cfg.Upstreams...), seed: append([]byte(nil), cfg.Seed...), dial: cfg.Dial, wrap: cfg.WrapUpstream}
	if len(m.seed) == 0 {
		m.seed = make([]byte, 32)
		if _, err := rand.Read(m.seed); err != nil {
			return nil, err
		}
	}
	if m.dial == nil {
		d := &net.Dialer{Timeout: streamSpliceDialTimeout}
		m.dial = d.DialContext
	}
	return m, nil
}

// upstream is the upstream for a peer at addr: by its IPv4 address or
// its IPv6 /64, not its port, so its every connection goes to the same
// one, even when it rotates through the /64 a single host is given.
func (m *DialMasquerade) upstream(addr net.Addr) string {
	h := hmac.New(sha256.New, m.seed)
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		ip := ap.Addr().Unmap().WithZone("")
		if ip.Is6() {
			ip = netip.PrefixFrom(ip, 64).Masked().Addr()
		}
		b := ip.As16()
		h.Write(b[:])
	} else {
		h.Write([]byte(addr.String()))
	}
	return m.ups[binary.BigEndian.Uint64(h.Sum(nil))%uint64(len(m.ups))]
}

// Splice relays conn, after prefix, to its peer's upstream.
func (m *DialMasquerade) Splice(conn net.Conn, prefix []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), streamSpliceDialTimeout)
	up, err := m.dial(ctx, "tcp", m.upstream(conn.RemoteAddr()))
	cancel()
	return spliceDialed(conn, prefix, up, err, m.wrap)
}

// TransparentMasqueradeConfig configures a TransparentMasquerade.
type TransparentMasqueradeConfig struct {
	// Upstream is the node, host:port: this server's own node-side address
	// when servers share a node, since two splices from one prober address
	// and port to a shared address would be the same 4-tuple there.
	Upstream string
	// Mark is the socket mark (SO_MARK), nonzero, that the host's routing
	// matches to bring the node's replies back to this host.
	Mark int
	// WrapUpstream, if set, wraps each upstream connection, as
	// DialMasqueradeConfig.WrapUpstream does.
	WrapUpstream func(net.Conn) net.Conn
}

// TransparentMasquerade splices over a connection from the prober's own
// address, IP and port (§18.6.1), so the node sees, answers and bans the
// real peer, and reports the address and port the prober connected from.
// It binds with IP_TRANSPARENT and sets SO_MARK, which need Linux and
// CAP_NET_ADMIN; the routing that brings replies back is the host's.
type TransparentMasquerade struct {
	cfg TransparentMasqueradeConfig
	// dial, set by tests, dials in place of the transparent dialer, which
	// needs privileges.
	dial func(network, addr string) (net.Conn, error)
}

// NewTransparentMasquerade returns a TransparentMasquerade. It fails off
// Linux.
func NewTransparentMasquerade(cfg TransparentMasqueradeConfig) (*TransparentMasquerade, error) {
	if !transparentSupported {
		return nil, errors.New("glamour: a transparent masquerade needs Linux")
	}
	if _, _, err := net.SplitHostPort(cfg.Upstream); err != nil {
		return nil, fmt.Errorf("glamour: transparent masquerade upstream %q: %w", cfg.Upstream, err)
	}
	if cfg.Mark == 0 {
		return nil, errors.New("glamour: a transparent masquerade needs a socket mark")
	}
	return &TransparentMasquerade{cfg: cfg}, nil
}

// dialer returns the dialer for a splice of a peer at from: bound to its
// address and port, in its family.
func (m *TransparentMasquerade) dialer(from net.Addr) (*net.Dialer, string, error) {
	ap, err := netip.ParseAddrPort(from.String())
	if err != nil {
		return nil, "", fmt.Errorf("glamour: transparent splice: the peer's address %q: %w", from, err)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	network := "tcp6"
	if ap.Addr().Is4() {
		network = "tcp4"
	}
	return &net.Dialer{
		Timeout:   streamSpliceDialTimeout,
		LocalAddr: net.TCPAddrFromAddrPort(ap),
		Control:   transparentControl(m.cfg.Mark),
	}, network, nil
}

// Splice relays conn, after prefix, to the node, from the peer's address.
func (m *TransparentMasquerade) Splice(conn net.Conn, prefix []byte) error {
	d, network, err := m.dialer(conn.RemoteAddr())
	if err != nil {
		conn.Close()
		return err
	}
	dial := d.Dial
	if m.dial != nil {
		dial = m.dial
	}
	up, err := dial(network, m.cfg.Upstream)
	return spliceDialed(conn, prefix, up, err, m.cfg.WrapUpstream)
}

// spliceDialed relays conn, after prefix, to up, the upstream a dial
// returned with err, through the masquerade's WrapUpstream hook, wrap. A
// failed dial or hook closes conn.
func spliceDialed(conn net.Conn, prefix []byte, up net.Conn, err error, wrap func(net.Conn) net.Conn) error {
	if err == nil {
		up, err = wrapUpstream(wrap, up)
	}
	if err != nil {
		conn.Close()
		return err
	}
	return spliceRelay(conn, prefix, up)
}

// wrapUpstream applies a WrapUpstream hook to up, just dialed, and keeps
// the half-close of up when the wrapper has none.
func wrapUpstream(wrap func(net.Conn) net.Conn, up net.Conn) (net.Conn, error) {
	if wrap == nil {
		return up, nil
	}
	w := wrap(up)
	if w == nil {
		up.Close()
		return nil, errors.New("glamour: WrapUpstream returned no connection")
	}
	// The relay sees only net.Conn's methods and CloseWrite, so io.Copy
	// can't reach a ReadFrom or WriteTo the wrapper inherits and go around
	// its Read and Write.
	if cw, ok := w.(closeWriter); ok {
		return halfCloseUpstream{w, cw}, nil
	}
	if cw, ok := up.(closeWriter); ok {
		return halfCloseUpstream{w, cw}, nil
	}
	return wrappedUpstream{w}, nil
}

type closeWriter interface{ CloseWrite() error }

// wrappedUpstream is a wrapped upstream with only net.Conn's methods.
type wrappedUpstream struct{ net.Conn }

// halfCloseUpstream is a wrapped upstream with only net.Conn's methods and
// a CloseWrite: the wrapper's, or else the upstream's.
type halfCloseUpstream struct {
	net.Conn
	cw closeWriter
}

func (c halfCloseUpstream) CloseWrite() error { return c.cw.CloseWrite() }

// spliceRelay writes prefix to up, then copies both ways until both
// directions end, passing each clean end of stream on as a half-close
// where the other connection can, and closes both. An error either way,
// such as a reset, closes both at once. The prefix goes from the forward
// copy's goroutine, with the reverse copy already running, so an upstream
// that writes before it reads can't deadlock it. The error returned is the
// first that either direction met before the relay closed anything itself:
// the errors its own closes cause in the other direction don't count.
func spliceRelay(conn net.Conn, prefix []byte, up net.Conn) error {
	var (
		mu     sync.Mutex
		first  error
		closed bool
	)
	end := func(err error) {
		mu.Lock()
		if !closed && err != nil {
			first = err
		}
		closed = true
		mu.Unlock()
		conn.Close()
		up.Close()
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, prefix []byte) {
		defer func() { done <- struct{}{} }()
		var err error
		if len(prefix) > 0 {
			_, err = dst.Write(prefix)
		}
		if err == nil {
			_, err = io.Copy(dst, src)
		}
		// A clean end of stream passes on as a half-close. An error (a
		// reset, say) or no half-close ends both, or the other direction
		// could wait forever on an idle peer.
		if cw, ok := dst.(interface{ CloseWrite() error }); err != nil || !ok || cw.CloseWrite() != nil {
			end(err)
		}
	}
	go pipe(conn, up, nil)
	go pipe(up, conn, prefix)
	<-done
	<-done
	end(nil)
	if errors.Is(first, net.ErrClosed) {
		return nil // closed from outside, as by the caller
	}
	return first
}
