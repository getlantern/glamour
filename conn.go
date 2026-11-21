package glamour

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Conn is a client's shaped connection: each Write is one QUIC datagram and
// each Read returns one. It deliberately does not implement syscall.Conn:
// quic-go would take the file descriptor and send unshaped packets around
// the wrapper (§9.2).
type Conn struct {
	c     net.Conn
	clock func() int64
	df    bool

	mu sync.Mutex // flow state
	f  *flow

	wmu   sync.Mutex // writes and the batch
	batch Batch
	timer *time.Timer

	rmu  sync.Mutex // reads and rbuf
	rbuf []byte

	closed atomic.Bool
}

// WrapConn shapes a connected UDP socket for one peer, normally as
// RoleClient. If the socket is (or wraps) a *net.UDPConn, Don't Fragment is
// set on it.
func (p *Program) WrapConn(c net.Conn, e Env) (*Conn, error) {
	clockFn, clk := e.clock()
	df := false
	if uc := findUDPConn(c); uc != nil && p.HasFraming() {
		df = SetDontFragment(uc)
	}
	f, err := p.newFlow(e, clk, df)
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, clock: clockFn, df: df, f: f, rbuf: make([]byte, capWire+1, capWire+17)}, nil
}

// DontFragment reports whether the socket underneath drops oversized
// datagrams, which makes QUIC path MTU discovery safe above this layer.
func (c *Conn) DontFragment() bool { return c.df }

func (c *Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	c.batch.Reset()
	err := c.f.Encode(&c.batch, b, c.clock())
	if err != nil {
		c.f.unsent() // nothing was sent
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if sent, err := c.send(); err != nil {
		// Undo the encode only if nothing left: once a datagram is on the
		// wire, its counters and message IDs are spent, and rewinding them
		// would reuse a nonce.
		if sent == 0 {
			c.mu.Lock()
			c.f.unsent()
			c.mu.Unlock()
		}
		return 0, err
	}
	c.armLocked()
	return len(b), nil
}

// send writes the batch and reports how many datagrams left before any
// error.
func (c *Conn) send() (int, error) {
	for i, d := range c.batch.d {
		if d.Delay > 0 {
			time.Sleep(d.Delay)
		}
		if _, err := c.c.Write(d.B); err != nil {
			return i, err
		}
	}
	return len(c.batch.d), nil
}

// armLocked schedules the periodic-injection timer. It runs on runtime
// timers, so an idle flow holds no goroutine.
func (c *Conn) armLocked() {
	c.mu.Lock()
	next := c.f.NextTimer()
	now := c.clock()
	c.mu.Unlock()
	if next == 0 || c.closed.Load() || c.timer != nil {
		return
	}
	c.timer = time.AfterFunc(time.Duration(max(next-now, 0)), c.tick)
}

func (c *Conn) tick() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.timer = nil
	if c.closed.Load() {
		return
	}
	c.mu.Lock()
	c.batch.Reset()
	c.f.Tick(&c.batch, c.clock())
	c.mu.Unlock()
	_, _ = c.send()
	c.armLocked()
}

func (c *Conn) Read(b []byte) (int, error) {
	if !c.f.p.HasFraming() {
		return c.c.Read(b)
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		n, err := c.c.Read(c.rbuf)
		if err != nil {
			return 0, err
		}
		if n > capWire {
			continue
		}
		var reply [capWire]byte
		c.mu.Lock()
		payload, rep, ok := c.f.Decode(c.rbuf[:n], c.clock())
		m := copy(reply[:], rep)
		// An oversized payload is dropped, as a real stack would: an error
		// here would let one datagram tear down the QUIC transport above.
		ok = ok && len(payload) <= len(b)
		k := 0
		if ok {
			k = copy(b, payload)
		}
		c.mu.Unlock()
		if m > 0 {
			c.c.Write(reply[:m])
		}
		if ok {
			return k, nil
		}
	}
}

func (c *Conn) Close() error {
	// Close the socket before taking the write lock: a write blocked under
	// backpressure holds it, and only closing the socket unblocks it.
	c.closed.Store(true)
	err := c.c.Close()
	c.wmu.Lock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.wmu.Unlock()
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.c.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.c.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.c.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.c.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.c.SetWriteDeadline(t) }

// findUDPConn unwraps c to the *net.UDPConn underneath, following the
// Upstream() convention sing-box wrappers use.
func findUDPConn(c any) *net.UDPConn {
	for range 16 {
		switch v := c.(type) {
		case *net.UDPConn:
			return v
		case interface{ Upstream() any }:
			c = v.Upstream()
		default:
			return nil
		}
	}
	return nil
}

// SetDontFragment sets the Don't Fragment bit on c, so oversized datagrams
// are dropped instead of fragmented, and reports whether it succeeded. The
// sagernet quic-go fork assumes DF on any socket it reaches through a
// wrapper, so every wrapped socket needs it, or MTU discovery must be
// disabled (QUICHints).
func SetDontFragment(c *net.UDPConn) bool { return setDontFragment(c) }

// ErrDead is wrapped by the errors a dead connection returns.
var ErrDead = errors.New("glamour: shaping unavailable")
