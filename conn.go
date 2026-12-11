package glamour

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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
	tmu   sync.Mutex // the periodic timer
	timer *time.Timer

	rmu      sync.Mutex // reads and rbuf
	oversize func(error) bool
	// udp: the socket underneath is a real UDP socket, where ECONNREFUSED on
	// a read only reports an ICMP port-unreachable (which an off-path
	// attacker can spoof), never a broken socket.
	udp  bool
	rbuf []byte

	writeGate
}

// writeGate tracks a connection's write deadline and closing, so a wait
// between writes ends at the deadline or on Close.
type writeGate struct {
	closed atomic.Bool
	done   chan struct{} // closed by Close; interrupts gap waits
	dlMu   sync.Mutex
	wdl    time.Time     // write deadline (zero for none); keeps its monotonic reading
	wdlCh  chan struct{} // signalled when the write deadline changes
	setMu  sync.Mutex    // orders deadline setters, socket and gate together
}

// setDeadline sets a deadline on the socket with set, then, if the socket
// took it, as the write deadline here, one setter at a time, so the two
// never disagree. set sets the write deadline, and the read deadline too
// for SetDeadline (bothDeadlines).
func (c *writeGate) setDeadline(t time.Time, set func(time.Time) error) error {
	c.setMu.Lock()
	defer c.setMu.Unlock()
	if err := set(t); err != nil {
		return err
	}
	c.setWriteDeadline(t)
	return nil
}

// bothDeadlines sets c's read deadline, then its write deadline, so that
// a setter's error says whether the write deadline took.
func bothDeadlines(c net.Conn) func(time.Time) error {
	return func(t time.Time) error {
		if err := c.SetReadDeadline(t); err != nil {
			return err
		}
		return c.SetWriteDeadline(t)
	}
}

func newWriteGate() writeGate {
	return writeGate{done: make(chan struct{}), wdlCh: make(chan struct{}, 1)}
}

// shut marks the gate closed, ending any wait.
func (c *writeGate) shut() {
	if c.closed.CompareAndSwap(false, true) {
		close(c.done)
	}
}

// WrapConn shapes a connected UDP socket for one peer, normally as
// RoleClient. If the socket is (or wraps) a *net.UDPConn, Don't Fragment is
// set on it.
func (p *Program) WrapConn(c net.Conn, e Env) (*Conn, error) {
	clockFn, clk := e.clock()
	df := false
	uc := findUDPConn(c)
	if uc != nil && p.HasFraming() {
		df = SetDontFragment(uc)
	}
	f, err := p.newFlow(e, clk, df)
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, clock: clockFn, df: df, f: f, rbuf: make([]byte, capWire+1, capWire+17), writeGate: newWriteGate(), oversize: isOversize, udp: uc != nil}, nil
}

// DontFragment reports whether the socket underneath drops oversized
// datagrams, which makes QUIC path MTU discovery safe above this layer.
func (c *Conn) DontFragment() bool { return c.df }

func (c *Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	c.batch.Reset()
	err := c.f.Encode(&c.batch, b, c.clock()) // undoes itself on error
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
	c.arm()
	return len(b), nil
}

// send writes the batch and reports how many datagrams left before any
// error.
func (c *Conn) send() (int, error) {
	for i, d := range c.batch.d {
		if d.Delay > 0 {
			if err := c.wait(d.Delay); err != nil {
				return i, err
			}
		}
		if _, err := c.c.Write(d.B); err != nil {
			return i, err
		}
	}
	return len(c.batch.d), nil
}

// wait sleeps for a prelude gap, but no longer than the write deadline
// allows, and returns at once if the connection is closed.
// A deadline changed during the wait (the usual way to abort a blocked
// write) takes effect at once.
func (c *writeGate) wait(d time.Duration) error {
	end := time.Now().Add(d)
	for {
		left, err := time.Until(end), error(nil)
		if dl := c.writeDeadline(); !dl.IsZero() {
			untilDL := time.Until(dl)
			if untilDL <= 0 {
				return os.ErrDeadlineExceeded
			}
			if untilDL < left {
				left, err = untilDL, os.ErrDeadlineExceeded
			}
		}
		if left <= 0 {
			return nil
		}
		t := time.NewTimer(left)
		select {
		case <-t.C:
			if err != nil {
				// The deadline may have moved later as the timer fired.
				if dl := c.writeDeadline(); dl.IsZero() || time.Until(dl) > 0 {
					continue
				}
			}
			return err
		case <-c.done:
			t.Stop()
			return net.ErrClosed
		case <-c.wdlCh:
			t.Stop() // re-check against the new deadline
		}
	}
}

// arm schedules the periodic-injection timer if one is due and none is
// set. It runs on runtime timers, so an idle flow holds no goroutine. It
// has its own lock, so reads can rearm it without waiting on writes.
func (c *Conn) arm() {
	if !c.f.p.hasPeriodic() {
		return
	}
	c.mu.Lock()
	next := c.f.NextTimer()
	now := c.clock()
	c.mu.Unlock()
	c.tmu.Lock()
	defer c.tmu.Unlock()
	if next == 0 || c.closed.Load() || c.timer != nil {
		return
	}
	c.timer = time.AfterFunc(time.Duration(max(next-now, 0)), c.tick)
}

func (c *Conn) tick() {
	// c.timer stays set until this callback has sent its batch, so arm()
	// calls from reads meanwhile don't schedule the same deadline again.
	if !c.closed.Load() {
		c.wmu.Lock()
		c.mu.Lock()
		c.batch.Reset()
		c.f.Tick(&c.batch, c.clock())
		c.mu.Unlock()
		_, _ = c.send()
		c.wmu.Unlock()
	}
	c.tmu.Lock()
	c.timer = nil
	c.tmu.Unlock()
	c.arm()
}

// received records receive activity, which keeps periodic injection
// running (while_active_ms counts traffic in either direction) and rearms
// a timer that stopped during an idle spell.
func (c *Conn) received() {
	if !c.f.p.hasPeriodic() {
		return
	}
	c.mu.Lock()
	c.f.lastActive = c.clock()
	c.mu.Unlock()
	c.arm()
}

func (c *Conn) Read(b []byte) (int, error) {
	if !c.f.p.HasFraming() {
		// Passthrough returns exactly what the socket does: the caller's
		// buffer, not the wire cap, bounds the datagram.
		n, err := c.c.Read(b)
		if err == nil {
			c.received()
		}
		return n, err
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		n, err := c.c.Read(c.rbuf)
		if c.oversize(err) {
			continue // drop it, as a datagram over the wire cap
		}
		if c.udp && errors.Is(err, syscall.ECONNREFUSED) {
			continue // the server side ignores the same trigger
		}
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
			c.arm() // Decode recorded the activity
			return k, nil
		}
	}
}

func (c *Conn) Close() error {
	// Close the socket before taking the write lock: a write blocked under
	// backpressure holds it, and only closing the socket unblocks it.
	c.shut()
	err := c.c.Close()
	c.tmu.Lock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.tmu.Unlock()
	return err
}

func (c *Conn) LocalAddr() net.Addr  { return c.c.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.c.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, bothDeadlines(c.c))
}

func (c *writeGate) writeDeadline() time.Time {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	return c.wdl
}

func (c *writeGate) setWriteDeadline(t time.Time) {
	c.dlMu.Lock()
	c.wdl = t
	c.dlMu.Unlock()
	select {
	case c.wdlCh <- struct{}{}:
	default: // a wake-up is already pending
	}
}
func (c *Conn) SetReadDeadline(t time.Time) error { return c.c.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, c.c.SetWriteDeadline)
}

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
