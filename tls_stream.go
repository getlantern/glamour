package glamour

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// HasTLSRules reports whether the spec has tls.client_hello rules.
func (p *Program) HasTLSRules() bool { return len(p.tlsRules) > 0 }

// WrapStream returns c with the spec's tls.client_hello rules applied to
// the ClientHello its TLS stack writes first (§17.6): it holds the first
// flight until it has the whole ClientHello message, then sends it
// reframed into records and cut into TCP writes as the first rule that
// fires decides, and every later byte untouched. The handshake message
// itself never changes, so the stack's transcript holds, whatever builds
// it: uTLS, crypto/tls or twiddle. A first flight that isn't a TLS
// ClientHello, or holds one past 16 KiB, goes out as written. A write
// error while the first flight goes out closes c, and every later Write
// returns that error: a TLS stack can't resume a ClientHello partly sent.
// Waits between writes end at the write deadline or on Close. The result
// has CloseWrite exactly when c does: c's own method, not one reached
// through Upstream(), since only the caller knows whether that is the
// connection's write side. With no tls.client_hello rules it returns c.
// Env.Seed, when set, makes the cuts deterministic, for tests.
//
// With a stream section, it frames the whole stream instead, as the client
// (§18): the first Read or Write sends the opening flights and runs the
// scripted opening, and from then on each Write's bytes go out as records.
// As with crypto/tls, the caller bounds the handshake with deadlines, which
// pass through to c. A handshake that fails, past a deadline or
// otherwise, closes c and returns an error wrapping ErrStreamHandshake;
// the caller redials. The stream needs Env.Key. Its CloseWrite, there
// when c has one, fails before the handshake.
func (p *Program) WrapStream(c net.Conn, env Env) (net.Conn, error) {
	if p.stream != nil {
		return p.wrapStreamFramed(c, env)
	}
	if len(p.tlsRules) == 0 {
		return c, nil
	}
	var s [32]byte
	if env.Seed != nil {
		s = *env.Seed
	} else if _, err := rand.Read(s[:]); err != nil {
		return nil, fmt.Errorf("glamour: seeding the stream: %w", err)
	}
	ts := &tlsStream{Conn: c, p: p, r: newPRNG(s), seed: binary.LittleEndian.Uint64(s[8:]), writeGate: newWriteGate()}
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		return halfCloseStream{ts}, nil
	}
	return ts, nil
}

// tlsStream holds a connection's first flight until it has the ClientHello.
type tlsStream struct {
	net.Conn
	p    *Program
	r    *prng
	seed uint64

	writeGate
	mu      sync.Mutex
	done    atomic.Bool // the first flight has gone out; write through, unlocked
	wclosed atomic.Bool // half-closed: a Write starting now fails with net.ErrClosed
	err     error       // the first flight failed: the stream is over
	buf     []byte      // the first flight so far
}

func (s *tlsStream) Write(b []byte) (int, error) {
	if s.wclosed.Load() {
		return 0, net.ErrClosed
	}
	if s.done.Load() {
		return s.Conn.Write(b)
	}
	s.mu.Lock()
	// Re-checked under the lock: a CloseWrite or the first flight may have
	// finished while this waited. Past the first flight, nothing writes
	// under s.mu, so a CloseWrite never waits for such a Write.
	if s.wclosed.Load() {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	if s.done.Load() {
		s.mu.Unlock()
		return s.Conn.Write(b)
	}
	defer s.mu.Unlock()
	if s.err != nil {
		return 0, s.err
	}
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if dl := s.writeDeadline(); !dl.IsZero() && time.Until(dl) <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	s.buf = append(s.buf, b...)
	h, need, ok := parseHelloFlight(s.buf)
	var err error
	n := 0 // of b's bytes, how many reached the socket
	switch {
	case !ok:
		// Not a ClientHello, or too long: as written. Bytes held before b
		// went first.
		var w int
		w, err = s.Conn.Write(s.buf)
		n = max(0, w-(len(s.buf)-len(b)))
	case need:
		return len(b), nil // hold it: the rest of the ClientHello is coming
	default:
		var w, hello int
		w, hello, err = s.send(h)
		switch {
		case hello < 0:
			n = max(0, w-(len(s.buf)-len(b)))
		case w >= hello:
			// Reframed, the hello counts once it's all out, then the
			// bytes after it.
			n = max(0, h.end+w-hello-(len(s.buf)-len(b)))
		}
	}
	s.buf = nil
	if err != nil {
		s.err = err
		s.Conn.Close()
		return n, err
	}
	s.done.Store(true)
	return len(b), nil
}

func (s *tlsStream) Close() error {
	s.shut()
	return s.Conn.Close()
}

// halfCloseStream is a tlsStream over a connection that can half-close.
type halfCloseStream struct{ *tlsStream }

// CloseWrite half-closes the connection: a first flight still held goes out
// first, as written, since no more of it is coming. If that send, or the
// half-close after it, fails, the stream ends as a failed Write ends it: the
// connection is closed and the error returned. With a first flight held and
// the write deadline past, it sends nothing and returns
// os.ErrDeadlineExceeded, keeping the flight. A half-close that fails with
// nothing held changes nothing. A Write that starts after a half-close fails
// with net.ErrClosed, and a second CloseWrite does nothing; a Write already
// under way, or overlapping the half-close, gets what the socket returns.
// Once the first flight is out, CloseWrite never waits for a Write.
func (s halfCloseStream) CloseWrite() error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	cw := s.Conn.(interface{ CloseWrite() error })
	// Once the first flight is out, Write doesn't hold s.mu. Until then this
	// waits for the first flight's writes, which the write deadline or Close
	// bounds, and the gaps between them, which the compiler caps at 200 ms.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	if s.wclosed.Load() {
		return nil
	}
	if s.err != nil {
		return s.err
	}
	held := !s.done.Load() && len(s.buf) > 0
	if dl := s.writeDeadline(); held && !dl.IsZero() && time.Until(dl) <= 0 {
		return os.ErrDeadlineExceeded
	}
	if held {
		if _, err := s.Conn.Write(s.buf); err != nil {
			return s.fail(err)
		}
		s.buf = nil
	}
	if err := cw.CloseWrite(); err != nil {
		if held {
			return s.fail(err)
		}
		return err
	}
	s.wclosed.Store(true)
	return nil
}

// fail ends the stream with err: the connection is closed, and every later
// Write returns err. s.mu is held.
func (s *tlsStream) fail(err error) error {
	s.err = err
	s.Conn.Close()
	return err
}

func (s *tlsStream) SetDeadline(t time.Time) error {
	return s.setDeadline(t, bothDeadlines(s.Conn))
}

func (s *tlsStream) SetWriteDeadline(t time.Time) error {
	return s.setDeadline(t, s.Conn.SetWriteDeadline)
}

// helloFlight is a first flight that holds a whole ClientHello.
type helloFlight struct {
	msg     []byte // the handshake message, its 4-byte header included
	version [2]byte
	framing []int  // where the stack's own records cut msg
	end     int    // the flight's bytes through the ClientHello's last record
	rest    []byte // bytes after it, sent after it
}

// parseHelloFlight reads a ClientHello's handshake message out of the TLS
// records starting b. need says more bytes must come first; !ok means b
// isn't a ClientHello this wrapper takes.
func parseHelloFlight(b []byte) (h *helloFlight, need, ok bool) {
	h = &helloFlight{}
	off := 0
	for {
		// A record's type and major version, as far as they've come.
		if len(b) > off && b[off] != 0x16 || len(b) > off+1 && b[off+1] != 3 {
			return nil, false, false
		}
		if len(b)-off < 5 {
			return nil, true, true
		}
		if off == 0 {
			h.version = [2]byte{b[1], b[2]}
		}
		n := int(binary.BigEndian.Uint16(b[off+3:]))
		if n == 0 || n > 1<<14+256 {
			return nil, false, false
		}
		if len(h.msg)+n > capTLSHello {
			return nil, false, false
		}
		if len(b)-off-5 < n {
			// Hold the rest only if the handshake bytes so far can still
			// begin a ClientHello this wrapper shapes.
			var hdr [4]byte
			k := copy(hdr[:], h.msg)
			k += copy(hdr[k:], b[off+5:])
			return nil, true, helloHeaderFits(hdr[:k])
		}
		if len(h.msg) > 0 {
			h.framing = append(h.framing, len(h.msg))
		}
		h.msg = append(h.msg, b[off+5:off+5+n]...)
		off += 5 + n
		if !helloHeaderFits(h.msg) {
			return nil, false, false
		}
		if len(h.msg) >= 4 {
			total := 4 + (int(h.msg[1])<<16 | int(h.msg[2])<<8 | int(h.msg[3]))
			if len(h.msg) >= total {
				if len(h.msg) > total {
					return nil, false, false // another message in its last record: leave it be
				}
				h.end, h.rest = off, b[off:]
				return h, false, true
			}
		}
	}
}

// helloHeaderFits reports whether handshake bytes, as far as they've come,
// can begin a ClientHello of at most capTLSHello bytes: type 1, and a
// length within the cap once the header is there.
func helloHeaderFits(m []byte) bool {
	if len(m) >= 1 && m[0] != 1 {
		return false // not a ClientHello
	}
	return len(m) < 4 || 4+(int(m[1])<<16|int(m[2])<<8|int(m[3])) <= capTLSHello
}

// helloPositions finds the named positions in a ClientHello message, as
// offsets into it; -1 where it lacks one.
func helloPositions(m []byte) [3]int {
	pos := [3]int{-1, -1, -1}
	off := 4 + 2 + 32 // header, legacy_version, random
	skip := func(lenBytes int) bool {
		if off+lenBytes > len(m) {
			return false
		}
		n := 0
		for _, c := range m[off : off+lenBytes] {
			n = n<<8 | int(c)
		}
		off += lenBytes + n
		return off <= len(m)
	}
	if !skip(1) || !skip(2) || !skip(1) || off+2 > len(m) { // session id, cipher suites, compression
		return pos
	}
	pos[posExtStart] = off
	end := off + 2 + int(binary.BigEndian.Uint16(m[off:]))
	off += 2
	for off+4 <= end && end <= len(m) {
		typ, n := binary.BigEndian.Uint16(m[off:]), int(binary.BigEndian.Uint16(m[off+2:]))
		if typ == 0 && off+4+n <= end && n >= 2 {
			pos[posSNIStart] = off
			// server_name_list: its length, then entries of a type, a
			// length and a name. The host name is the type-0 entry.
			lend := off + 6 + int(binary.BigEndian.Uint16(m[off+4:]))
			for e := off + 6; lend <= off+4+n && e+3 <= lend; {
				nl := int(binary.BigEndian.Uint16(m[e+1:]))
				if e+3+nl > lend {
					break
				}
				if m[e] == 0 {
					if nl >= 2 {
						pos[posSNIMiddle] = e + 3 + nl/2
					}
					break
				}
				e += 3 + nl
			}
			break
		}
		off += 4 + n
	}
	return pos
}

// cuts draws n−1 cuts in (0, size): the named positions first, then
// random others, sorted and distinct. Fewer come back when there isn't
// room.
func cuts(r *prng, n, size int, named []int) []int {
	var out []int
	for _, c := range named {
		if c > 0 && c < size && !slices.Contains(out, c) && len(out) < n-1 {
			out = append(out, c)
		}
	}
	for tries := 0; len(out) < n-1 && tries < 64 && size > 1; tries++ {
		if c := 1 + int(r.Uint64()%uint64(size-1)); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// send writes h as the first tls.client_hello rule that fires decides. It
// draws everything before it writes, in this order: each rule's p until
// one fires, that rule's choices and piece counts in tree order, then the
// record cuts, the write cuts and the gaps between writes. It returns the
// bytes that reached the socket and, when it reframed the hello, so that
// they no longer map onto the caller's, the reframed hello's length; -1
// when it didn't.
func (s *tlsStream) send(h *helloFlight) (written, hello int, err error) {
	var pl tlsPlan
	for _, r := range s.p.tlsRules {
		if r.p != nil && int64(s.r.Uint64()%100) >= r.p.sample(s.r, s.seed) {
			continue
		}
		pl.run(r.do, s.r, s.seed)
		break
	}
	pos := helloPositions(h.msg)
	named := func(at []tlsPos) []int {
		var out []int
		for _, p := range at {
			out = append(out, pos[p])
		}
		return out
	}
	// Records: the stack's own framing, or the split's.
	flight, framing := s.buf[:h.end], h.framing
	if pl.split != nil {
		framing = cuts(s.r, pl.splitN, len(h.msg), named(pl.split.at))
		flight = nil
		start := 0
		for _, c := range append(slices.Clone(framing), len(h.msg)) {
			flight = append(flight, 0x16, h.version[0], h.version[1], byte((c-start)>>8), byte(c-start))
			flight = append(flight, h.msg[start:c]...)
			start = c
		}
	}
	stream := append(slices.Clone(flight), h.rest...)
	// Writes: one, or the segment's, with their gaps.
	var writes []int
	var gaps []time.Duration
	if pl.segment != nil {
		// A message offset in stream coordinates: past every record header
		// up to its record's, and before a record's header when it starts
		// one.
		toStream := func(m int) int {
			if m < 0 {
				return -1
			}
			k := 0
			for _, c := range framing {
				if c <= m {
					k++
				}
			}
			if slices.Contains(framing, m) {
				return m + 5*k
			}
			return m + 5*(k+1)
		}
		var at []int
		for _, m := range named(pl.segment.at) {
			at = append(at, toStream(m))
		}
		writes = cuts(s.r, pl.segmentN, len(flight), at)
		if pl.segment.delay != nil {
			for range writes {
				gaps = append(gaps, time.Duration(pl.segment.delay.sample(s.r, s.seed))*time.Millisecond)
			}
		}
		setNoDelay(s.Conn)
	}
	hello = -1
	if pl.split != nil {
		hello = len(flight)
	}
	start := 0
	for i, c := range append(writes, len(stream)) {
		if i > 0 && i <= len(gaps) && gaps[i-1] > 0 {
			if err := s.wait(gaps[i-1]); err != nil {
				return written, hello, err
			}
		}
		n, err := s.Conn.Write(stream[start:c])
		written += n
		if err != nil {
			return written, hello, err
		}
		start = c
	}
	return written, hello, nil
}

// setNoDelay turns off Nagle on the TCP connection c is or wraps.
func setNoDelay(c any) {
	if nd, ok := under[interface{ SetNoDelay(bool) error }](c); ok {
		_ = nd.SetNoDelay(true)
	}
}

// under finds a T in c or a connection c wraps, following the Upstream()
// convention sing-box wrappers use.
func under[T any](c any) (T, bool) {
	for range 16 {
		if v, ok := c.(T); ok {
			return v, true
		}
		u, ok := c.(interface{ Upstream() any })
		if !ok {
			break
		}
		c = u.Upstream()
	}
	var zero T
	return zero, false
}
