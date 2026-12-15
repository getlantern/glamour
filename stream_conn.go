package glamour

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrStreamHandshake is wrapped by the error a framed stream returns when
// its handshake fails: the peer's terminator never came within the
// garbage limit, its records didn't authenticate, or the handshake's
// deadline passed. The connection is closed. A client whose tag the server
// rejected (a clock more than an epoch off, or an opening that arrived
// late) sees this, since the server splices it to a real node, so the
// caller redials with a fresh opening and counts the failure (§18.7).
var ErrStreamHandshake = errors.New("glamour: stream handshake failed")

// streamHandshakeTimeout bounds a stream's handshake, on top of any
// deadline the caller sets.
var streamHandshakeTimeout = 20 * time.Second

// streamWriteBatch is about how many bytes of records a Write seals before
// it sends them, so a large Write doesn't hold its whole ciphertext.
const streamWriteBatch = 64 << 10

// streamMaxRecords is how many records a direction sends before the
// connection closes: its counter is the nonce, and must never repeat.
const streamMaxRecords = 1 << 32

var (
	errStreamNoTerminator    = fmt.Errorf("no terminator within %d bytes of garbage", maxStreamGarbage)
	errStreamTag             = errors.New("the tag doesn't check out")
	errStreamAuth            = errors.New("glamour: stream: a record doesn't authenticate")
	errStreamRecordSize      = errors.New("glamour: stream: a record is over max_contents")
	errStreamRecords         = errors.New("glamour: stream: a direction reached 2^32 records")
	errStreamScripted        = errors.New("glamour: stream: a record of the peer's flights or opening is a decoy, or isn't the spec's size")
	errStreamEarlyCloseWrite = errors.New("glamour: stream: CloseWrite before the handshake")
)

// HasStream reports whether the spec has a stream section, which
// WrapStream frames.
func (p *Program) HasStream() bool { return p.stream != nil }

// wrapStreamFramed returns c framed by the stream section, as the client.
func (p *Program) wrapStreamFramed(c net.Conn, env Env) (net.Conn, error) {
	s, err := p.newStreamConn(c, env, sideClient)
	if err != nil {
		return nil, err
	}
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		return halfCloseFramed{s}, nil
	}
	return s, nil
}

// streamDir is one direction's record state.
type streamDir struct {
	aead   cipher.AEAD
	lenKey []byte
	n      uint64 // records so far: the nonce of the next
	aad    []byte // the sender's garbage, which its first record authenticates
}

func (d *streamDir) nonce() (n [12]byte) {
	binary.LittleEndian.PutUint64(n[:], d.n)
	return n
}

// seal appends a record of contents to dst.
func (d *streamDir) seal(dst []byte, hdr byte, contents []byte, c *streamCfg) ([]byte, error) {
	if d.n >= streamMaxRecords {
		return dst, errStreamRecords
	}
	nonce := d.nonce()
	var l [3]byte
	putStreamLen(l[:c.lenBytes], len(contents), c.lenLE)
	xorChaCha20(d.lenKey, &nonce, l[:c.lenBytes])
	dst = append(dst, l[:c.lenBytes]...)
	start := len(dst)
	dst = append(dst, hdr)
	dst = append(dst, contents...)
	var aad []byte
	if d.n == 0 {
		aad = d.aad
	}
	dst = d.aead.Seal(dst[:start], nonce[:], dst[start:], aad)
	d.n++
	return dst, nil
}

// length reads the length of the record starting b.
func (d *streamDir) length(b []byte, c *streamCfg) int {
	nonce := d.nonce()
	var l [3]byte
	copy(l[:], b[:c.lenBytes])
	xorChaCha20(d.lenKey, &nonce, l[:c.lenBytes])
	n := 0
	for i := range c.lenBytes {
		if c.lenLE {
			n |= int(l[i]) << (8 * i)
		} else {
			n = n<<8 | int(l[i])
		}
	}
	return n
}

func putStreamLen(b []byte, n int, le bool) {
	for i := range b {
		if le {
			b[i] = byte(n >> (8 * i))
		} else {
			b[len(b)-1-i] = byte(n >> (8 * i))
		}
	}
}

// streamConn is a stream framed by a spec's stream section, as the client
// or, for tests and the server to come, the server. It runs the handshake
// on the first Read or Write.
type streamConn struct {
	net.Conn
	c      *streamCfg
	me     int
	r      *prng
	seed   uint64
	master []byte
	tagKey []byte
	unix   func() int64 // Unix nanoseconds

	hsLock      chan struct{} // held while the handshake runs
	hsDone      atomic.Bool
	hsErr       atomic.Pointer[error] // the handshake failed: the stream is over
	hsExpired   atomic.Bool           // the handshake's deadline closed the connection
	closed      chan struct{}
	closeOnce   sync.Once
	mine, peer  [][]byte // each side's fields, as sent and received
	recvd       int      // the peer's fields received so far
	window      [2][]byte
	term        [2][]byte
	peerOpen    []int // the peer's opening record sizes, in order
	peerOpenGot int

	rmu   sync.Mutex
	rbuf  []byte
	roff  int
	plain []byte // a record's contents not yet read
	rerr  error
	in    streamDir

	wmu     sync.Mutex
	out     streamDir
	wbuf    []byte
	werr    error
	wclosed bool

	// The caller's deadlines, and the handshake's while it runs: hsEnd,
	// and the deadline of the Read or Write that started it, both
	// enforced by hsTimer, which closes the connection.
	dlMu       sync.Mutex
	rdl, wdl   time.Time
	dlChanged  chan struct{} // closed when a deadline changes
	hsRunning  bool
	hsForWrite bool
	hsEnd      time.Time
	hsTimer    *time.Timer
	hsGen      uint64
}

func (p *Program) newStreamConn(c net.Conn, env Env, me int) (*streamConn, error) {
	k, err := p.deriveKeys(env.Key)
	if err != nil {
		return nil, err
	}
	var seed [32]byte
	if env.Seed != nil {
		seed = *env.Seed
	} else if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("glamour: seeding the stream: %w", err)
	}
	cfg := p.stream
	tagKey, err := hkdf.Key(sha256.New, k.master, nil, cfg.info+"/tag", 32)
	if err != nil {
		return nil, err
	}
	s := &streamConn{
		Conn: c, c: cfg, me: me, r: newPRNG(seed), seed: binary.LittleEndian.Uint64(seed[8:]),
		master: k.master, tagKey: tagKey, unix: func() int64 { return time.Now().UnixNano() },
		mine: make([][]byte, len(cfg.fields[me])), peer: make([][]byte, len(cfg.fields[1-me])),
		hsLock: make(chan struct{}, 1), closed: make(chan struct{}), dlChanged: make(chan struct{}),
	}
	if env.Clock != nil {
		clk, ws := env.Clock, env.WallStart
		s.unix = func() int64 { return ws + clk() }
	}
	// The opening bytes come first, so the keys follow from the peer's.
	s.mine[0] = make([]byte, cfg.fields[me][0].width)
	s.r.fill(s.mine[0])
	for _, o := range cfg.opening {
		if o.side != me {
			s.peerOpen = append(s.peerOpen, o.sizes...)
		}
	}
	return s, nil
}

// handshake runs the flights and the scripted opening, once, receiving
// all the peer's and sending all its own. Run for a Write, it sends the
// first of b's records with its last bytes, and returns how many of b's
// bytes it sent. Its own deadline and that of the Read or Write that
// started it bound it, on reads and writes alike; one that waits for it
// gives up at its own deadline. A failure closes the connection.
func (s *streamConn) handshake(forWrite bool, b []byte) (int, error) {
	if s.hsDone.Load() {
		return 0, nil
	}
	if e := s.hsErr.Load(); e != nil {
		return 0, *e
	}
	if err := s.lockHandshake(forWrite); err != nil {
		return 0, err
	}
	defer func() { <-s.hsLock }()
	if s.hsDone.Load() {
		return 0, nil
	}
	if e := s.hsErr.Load(); e != nil {
		return 0, *e
	}
	s.dlMu.Lock()
	s.hsRunning, s.hsForWrite, s.hsEnd = true, forWrite, time.Now().Add(streamHandshakeTimeout)
	s.armLocked()
	s.dlMu.Unlock()
	out, err := s.runHandshake()
	n := 0
	if err == nil && forWrite {
		out, n, err = s.sealBatch(out, b)
	}
	if err == nil && len(out) > 0 {
		_, err = s.Conn.Write(out)
	}
	s.dlMu.Lock()
	s.hsRunning = false
	s.armLocked()
	s.dlMu.Unlock()
	if s.hsExpired.Load() {
		err = os.ErrDeadlineExceeded
	}
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrStreamHandshake, err)
		s.hsErr.Store(&err)
		s.Conn.Close()
		return 0, err
	}
	s.hsDone.Store(true)
	return n, nil
}

// lockHandshake waits its turn at the handshake, until the deadline of the
// Read or Write waiting, or Close.
func (s *streamConn) lockHandshake(forWrite bool) error {
	for {
		s.dlMu.Lock()
		dl, changed := s.rdl, s.dlChanged
		if forWrite {
			dl = s.wdl
		}
		s.dlMu.Unlock()
		var expired <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			expired = t.C
		}
		var err error
		again := false
		select {
		case s.hsLock <- struct{}{}:
		case <-expired:
			err = os.ErrDeadlineExceeded
		case <-changed:
			again = true
		case <-s.closed:
			err = net.ErrClosed
		}
		if t != nil {
			t.Stop()
		}
		if !again {
			return err
		}
	}
}

// armLocked sets hsTimer to the handshake's deadline, or stops it once
// the handshake is over. s.dlMu is held.
func (s *streamConn) armLocked() {
	if s.hsTimer != nil {
		s.hsTimer.Stop()
		s.hsTimer = nil
	}
	s.hsGen++
	if !s.hsRunning {
		return
	}
	op := s.rdl
	if s.hsForWrite {
		op = s.wdl
	}
	gen := s.hsGen
	s.hsTimer = time.AfterFunc(time.Until(earliest(s.hsEnd, op)), func() {
		s.dlMu.Lock()
		defer s.dlMu.Unlock()
		if s.hsGen == gen && s.hsRunning {
			s.hsExpired.Store(true)
			s.Conn.Close()
		}
	})
}

func (s *streamConn) runHandshake() ([]byte, error) {
	c := s.c
	var out []byte
	flush := func() error {
		if len(out) == 0 {
			return nil
		}
		_, err := s.Conn.Write(out)
		out = nil
		return err
	}
	for _, f := range c.flights {
		if f.side != s.me {
			continue
		}
		if s.recvd <= f.after {
			if err := flush(); err != nil {
				return nil, err
			}
			if err := s.recvTo(f.after); err != nil {
				return nil, err
			}
		}
		var err error
		if out, err = s.emit(out, f); err != nil {
			return nil, err
		}
	}
	before := 0 // the peer's opening records in entries before this one
	for _, o := range c.opening {
		if o.side != s.me {
			before += len(o.sizes)
			continue
		}
		if o.waits && s.peerOpenGot < before {
			if err := flush(); err != nil {
				return nil, err
			}
			if err := s.recvTo(len(s.peer) - 1); err != nil {
				return nil, err
			}
			for s.peerOpenGot < before {
				if err := s.recvOpening(); err != nil {
					return nil, err
				}
			}
		}
		for _, n := range o.sizes {
			b := make([]byte, n)
			s.r.fill(b)
			var err error
			if out, err = s.out.seal(out, 0, b, c); err != nil {
				return nil, err
			}
		}
	}
	// The peer's flights and opening end the handshake too.
	if s.recvd < len(s.peer) || s.peerOpenGot < len(s.peerOpen) {
		if err := flush(); err != nil {
			return nil, err
		}
		if err := s.recvTo(len(s.peer) - 1); err != nil {
			return nil, err
		}
		for s.peerOpenGot < len(s.peerOpen) {
			if err := s.recvOpening(); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// emit appends flight f's fields to out.
func (s *streamConn) emit(out []byte, f streamFlight) ([]byte, error) {
	c, me := s.c, s.me
	for i := f.start; i < f.end; i++ {
		fd := &c.fields[me][i]
		var b []byte
		switch fd.kind {
		case sfRandom:
			if i == 0 {
				b = s.mine[0]
				break
			}
			n := fd.width
			if fd.size != nil {
				n = int(fd.size.sample(s.r, s.seed))
			}
			b = make([]byte, n)
			s.r.fill(b)
		case sfTag:
			b = s.tag(fd, s.mine, s.epoch())
		case sfTerminator:
			if s.term[me] == nil {
				return nil, errors.New("a terminator before the session keys")
			}
			b = s.term[me]
			s.out.aad = s.window[me]
		case sfRecord:
			var err error
			if out, err = s.out.seal(out, 0, nil, c); err != nil {
				return nil, err
			}
			continue
		}
		s.mine[i] = b
		if i > 0 && i < c.term[me] {
			s.window[me] = append(s.window[me], b...)
		}
		out = append(out, b...)
	}
	return out, nil
}

// recvTo receives the peer's fields through index idx.
func (s *streamConn) recvTo(idx int) error {
	peer := 1 - s.me
	fs := s.c.fields[peer]
	for s.recvd <= idx {
		i := s.recvd
		f := &fs[i]
		switch {
		case f.kind == sfRecord:
			if err := s.recvScripted(0); err != nil {
				return err
			}
		case f.size != nil:
			g, err := s.scan(len(s.window[peer]))
			if err != nil {
				return err
			}
			s.peer[i] = g
			s.window[peer] = append(s.window[peer], g...)
			s.in.aad = s.window[peer]
			s.recvd++ // the terminator, found with it
		case f.kind == sfTerminator:
			b, err := s.take(streamTermLen)
			if err != nil {
				return err
			}
			if !hmac.Equal(b, s.term[peer]) {
				return errStreamNoTerminator
			}
			s.in.aad = s.window[peer]
		default:
			b, err := s.take(f.width)
			if err != nil {
				return err
			}
			s.peer[i] = bytes.Clone(b)
			if f.kind == sfTag && !s.tagValid(f, s.peer, s.peer[i]) {
				return errStreamTag
			}
			if i == 0 {
				if err := s.deriveKeys(); err != nil {
					return err
				}
			} else {
				s.window[peer] = append(s.window[peer], s.peer[i]...)
			}
		}
		s.recvd++
	}
	return nil
}

// recvOpening reads one of the peer's opening records.
func (s *streamConn) recvOpening() error {
	if err := s.recvScripted(s.peerOpen[s.peerOpenGot]); err != nil {
		return err
	}
	s.peerOpenGot++
	return nil
}

// recvScripted reads the next record, which the peer's flights or opening
// script: no decoy, with n content bytes.
func (s *streamConn) recvScripted(n int) error {
	hdr, b, err := s.readRecord(false)
	if err != nil {
		return err
	}
	if hdr&s.c.decoy != 0 || len(b) != n {
		return errStreamScripted
	}
	return nil
}

// deriveKeys derives the session keys once both sides' opening bytes are
// known (§18.3): HKDF-SHA256 over the spec's key, salted with the opening
// bytes in the order keys.salt names them, expanded into six outputs, a
// length key, an AEAD key and a terminator per side.
func (s *streamConn) deriveKeys() error {
	var salt []byte
	for _, side := range s.c.saltSide {
		if side == s.me {
			salt = append(salt, s.mine[0]...)
		} else {
			salt = append(salt, s.peer[0]...)
		}
	}
	prk, err := hkdf.Extract(sha256.New, s.master, salt)
	if err != nil {
		return err
	}
	var dirs [2]streamDir
	for side := range 2 {
		label := s.c.info + "/" + sideNames[side] + "/"
		l, err1 := hkdf.Expand(sha256.New, prk, label+"length", 32)
		a, err2 := hkdf.Expand(sha256.New, prk, label+"aead", 32)
		t, err3 := hkdf.Expand(sha256.New, prk, label+"terminator", streamTermLen)
		if err := errors.Join(err1, err2, err3); err != nil {
			return err
		}
		aead, err := chacha20poly1305.New(a)
		if err != nil {
			return err
		}
		dirs[side] = streamDir{aead: aead, lenKey: l}
		s.term[side] = t
	}
	s.out, s.in = dirs[s.me], dirs[1-s.me]
	return nil
}

// epoch is the tag's epoch: Unix seconds over classify.epoch_s.
func (s *streamConn) epoch() int64 {
	return s.unix() / 1e9 / s.c.epochS
}

// tag computes a tag over fields and epoch: HMAC-SHA256 under a key
// derived from the spec's, truncated to the tag's width.
func (s *streamConn) tag(f *sfield, fields [][]byte, epoch int64) []byte {
	m := hmac.New(sha256.New, s.tagKey)
	for _, in := range f.over {
		if in < 0 {
			var e [8]byte
			binary.BigEndian.PutUint64(e[:], uint64(epoch))
			m.Write(e[:])
			continue
		}
		m.Write(fields[in])
	}
	return m.Sum(nil)[:f.width]
}

// tagValid reports whether got is the tag for the current epoch or the one
// before or after (§18.6).
func (s *streamConn) tagValid(f *sfield, fields [][]byte, got []byte) bool {
	e := s.epoch()
	ok := false
	for d := int64(-1); d <= 1; d++ {
		ok = hmac.Equal(s.tag(f, fields, e+d), got) || ok
	}
	return ok
}

// fill buffers at least n unread bytes.
func (s *streamConn) fill(n int) error {
	for len(s.rbuf)-s.roff < n {
		if s.roff > 0 {
			s.rbuf = s.rbuf[:copy(s.rbuf, s.rbuf[s.roff:])]
			s.roff = 0
		}
		if cap(s.rbuf) < n {
			b := make([]byte, len(s.rbuf), max(n, 16<<10))
			copy(b, s.rbuf)
			s.rbuf = b
		}
		m, err := s.Conn.Read(s.rbuf[len(s.rbuf):cap(s.rbuf)])
		s.rbuf = s.rbuf[:len(s.rbuf)+m]
		if err != nil && len(s.rbuf)-s.roff < n {
			return err
		}
	}
	return nil
}

// take consumes n bytes, valid until the next read.
func (s *streamConn) take(n int) ([]byte, error) {
	if err := s.fill(n); err != nil {
		return nil, unexpectedEOF(err)
	}
	b := s.rbuf[s.roff : s.roff+n]
	s.roff += n
	return b, nil
}

func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// scan consumes the peer's garbage, after prefix bytes of its window, and
// its terminator, and returns the garbage. Like Core, it gives up when
// the window would pass maxStreamGarbage bytes with no terminator after it.
func (s *streamConn) scan(prefix int) ([]byte, error) {
	term := s.term[1-s.me]
	limit := maxStreamGarbage - prefix
	for {
		buf := s.rbuf[s.roff:]
		if i := bytes.Index(buf[:min(len(buf), limit+streamTermLen)], term); i >= 0 {
			g := bytes.Clone(buf[:i])
			s.roff += i + streamTermLen
			return g, nil
		}
		if len(buf) >= limit+streamTermLen {
			return nil, errStreamNoTerminator
		}
		if err := s.fill(len(buf) + 1); err != nil {
			return nil, unexpectedEOF(err)
		}
	}
}

// readRecord reads the next record, or with skipDecoys the next that isn't
// a decoy, and returns its header and contents, valid until the next read.
// A record cut by a deadline stays buffered, so a later read resumes it.
func (s *streamConn) readRecord(skipDecoys bool) (byte, []byte, error) {
	c := s.c
	for {
		if s.in.n >= streamMaxRecords {
			return 0, nil, errStreamRecords
		}
		if err := s.fill(c.lenBytes); err != nil {
			if err == io.EOF && len(s.rbuf) == s.roff {
				return 0, nil, io.EOF
			}
			return 0, nil, unexpectedEOF(err)
		}
		n := s.in.length(s.rbuf[s.roff:], c)
		if n > c.max {
			return 0, nil, errStreamRecordSize
		}
		total := c.lenBytes + 1 + n + streamAEADTag
		if err := s.fill(total); err != nil {
			return 0, nil, unexpectedEOF(err)
		}
		rec := s.rbuf[s.roff+c.lenBytes : s.roff+total]
		nonce := s.in.nonce()
		var aad []byte
		if s.in.n == 0 {
			aad = s.in.aad
		}
		pt, err := s.in.aead.Open(rec[:0], nonce[:], rec, aad)
		if err != nil {
			return 0, nil, errStreamAuth
		}
		s.roff += total
		s.in.n++
		if skipDecoys && pt[0]&c.decoy != 0 {
			continue
		}
		return pt[0], pt[1:], nil
	}
}

func (s *streamConn) Read(b []byte) (int, error) {
	if _, err := s.handshake(false, nil); err != nil {
		return 0, err
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.plain) == 0 {
		if s.rerr != nil {
			return 0, s.rerr
		}
		if len(b) == 0 {
			return 0, nil
		}
		_, pt, err := s.readRecord(true)
		if err != nil {
			return 0, s.failRead(err)
		}
		s.plain = pt
	}
	n := copy(b, s.plain)
	s.plain = s.plain[n:]
	return n, nil
}

// failRead ends reading with err, unless a deadline cut it, which a later
// Read resumes from. Anything but the end of the stream closes the
// connection.
func (s *streamConn) failRead(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	s.rerr = err
	if err != io.EOF {
		s.Conn.Close()
	}
	return err
}

// Write sends b as records of at most max_contents bytes, sealed and sent
// about streamWriteBatch bytes at a time. A failed write closes the
// connection, since its records' nonces are spent, and every later Write
// returns the error.
func (s *streamConn) Write(b []byte) (int, error) {
	sent, err := s.handshake(true, b)
	if err != nil {
		return 0, err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if sent == len(b) {
		return sent, nil
	}
	if s.werr != nil {
		return 0, s.werr
	}
	if s.wclosed {
		return 0, net.ErrClosed
	}
	for sent < len(b) {
		out, n, err := s.sealBatch(s.wbuf[:0], b[sent:])
		if err != nil {
			return sent, s.failWrite(err)
		}
		s.wbuf = out[:0]
		if _, err := s.Conn.Write(out); err != nil {
			return sent, s.failWrite(err)
		}
		sent += n
	}
	return sent, nil
}

// sealBatch appends records of b's first bytes to out, at least one and
// until out reaches streamWriteBatch, and returns how many it sealed.
func (s *streamConn) sealBatch(out, b []byte) ([]byte, int, error) {
	k := 0
	for k < len(b) && (k == 0 || len(out) < streamWriteBatch) {
		n := min(len(b)-k, s.c.max)
		var err error
		if out, err = s.out.seal(out, 0, b[k:k+n], s.c); err != nil {
			return out, k, err
		}
		k += n
	}
	return out, k, nil
}

// failWrite ends writing with err and closes the connection. s.wmu is held.
func (s *streamConn) failWrite(err error) error {
	s.werr = err
	s.Conn.Close()
	return err
}

// Close closes the connection, ending a handshake and any wait for one.
func (s *streamConn) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

func (s *streamConn) SetDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	s.rdl, s.wdl = t, t
	s.deadlineChangedLocked()
	return s.Conn.SetDeadline(t)
}

func (s *streamConn) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	s.rdl = t
	s.deadlineChangedLocked()
	return s.Conn.SetReadDeadline(t)
}

func (s *streamConn) SetWriteDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	s.wdl = t
	s.deadlineChangedLocked()
	return s.Conn.SetWriteDeadline(t)
}

// deadlineChangedLocked wakes those waiting for the handshake and moves
// the handshake's own deadline. s.dlMu is held.
func (s *streamConn) deadlineChangedLocked() {
	close(s.dlChanged)
	s.dlChanged = make(chan struct{})
	if s.hsRunning {
		s.armLocked()
	}
}

// earliest is the earlier of two deadlines, zero meaning none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// halfCloseFramed is a streamConn over a connection that can half-close.
type halfCloseFramed struct{ *streamConn }

// CloseWrite half-closes the connection. Before the handshake it does
// nothing and returns an error, as crypto/tls does, since the handshake
// needs to write. It waits for a Write under way, so records go out whole.
// A Write that starts after it fails with net.ErrClosed.
func (s halfCloseFramed) CloseWrite() error {
	if !s.hsDone.Load() {
		return errStreamEarlyCloseWrite
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.werr != nil {
		return s.werr
	}
	if s.wclosed {
		return nil
	}
	if err := s.Conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return err
	}
	s.wclosed = true
	return nil
}
