package glamour

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// StreamPeerTimeout is Bitcoin Core's connect timeout (-peertimeout): a
// node drops a peer whose handshake hasn't finished by then (§18.6). A
// server sets it as the connection's deadline before the handshake, as
// with crypto/tls, and clears it after.
const StreamPeerTimeout = 60 * time.Second

// ErrStreamSpliced is wrapped by the error StreamServer.Accept returns for
// a connection it didn't serve: it handed the connection to the
// masquerade, which has finished with it.
var ErrStreamSpliced = errors.New("glamour: stream connection spliced to the masquerade")

// A StreamMasquerade takes over a connection the server won't serve,
// whose first bytes, already read, are prefix (§18.6.1). It relays the
// connection both ways to a real service, with no interpretation, closes
// it when done, and returns once both directions have ended.
type StreamMasquerade interface {
	Splice(conn net.Conn, prefix []byte) error
}

// StreamServerConfig configures a StreamServer.
type StreamServerConfig struct {
	// Env carries the spec's key. Seed, Clock and WallStart pin the
	// randomness and the epoch's clock, for tests.
	Env Env
	// Masquerade takes every connection the server doesn't serve.
	Masquerade StreamMasquerade
	// StateDir holds the replay cache, so it survives a restart (§18.6).
	// It must be durable: on a volume that outlives the process and the
	// container. The server locks it, and NewStreamServer fails while
	// another holds it. A start with no state the server can trust (the
	// first start, a wiped or unreadable directory, one that fails a test
	// write, a reboot, a crash or kill of the last run, which Close didn't
	// end cleanly, or a change of classify.epoch_s, classify.replay_per_epoch
	// or the key) serves nothing for up to three epochs, since an opening
	// served before it could otherwise be replayed; so does every start
	// with StateDir empty, which keeps the cache in memory. Without StateDir
	// the latest epoch the clock has shown is lost on a restart too, so
	// replay protection doesn't survive a restart combined with a clock
	// rollback: production should always set a durable StateDir.
	//
	// Such a start still returns a server, which splices every connection
	// until the hold ends, as long as it can record the hold in StateDir.
	// When it can't, as in a read-only directory, NewStreamServer returns
	// an error and no server, so there is nothing to Accept with: the
	// caller should keep the cover up by handing each connection straight
	// to the masquerade (Splice with a nil prefix) while it fixes the
	// directory or retries NewStreamServer, and must not serve without one.
	// The server keeps two small reserve files in StateDir, one it gives
	// up to record its state and one to record openings when the volume
	// fills.
	StateDir string
	// BootID returns the host's boot ID; nil reads the system's. A
	// failure, or an empty ID, counts as a reboot on every start.
	BootID func() (string, error)
	// Logf, if set, says why a start holds.
	Logf func(format string, args ...any)
}

// StreamServer is the server side of a spec's stream section (§18.6):
// it classifies each accepted connection from its opening, then serves it
// or splices it to the masquerade. One StreamServer serves all of a
// server's listeners (IPv4 and IPv6 alike), since an opening served on one
// must not be served again on another, and a reload hands its StateDir on
// by closing the old server before making the new.
type StreamServer struct {
	p      *Program
	env    Env
	masq   StreamMasquerade
	tagKey []byte
	tag    int // the client's tag field
	need   int // opening bytes through the tag
	unix   func() int64
	replay *streamReplay
	conns  atomic.Uint64
}

// NewStreamServer returns the server for p's stream section.
func (p *Program) NewStreamServer(cfg StreamServerConfig) (*StreamServer, error) {
	c := p.stream
	if c == nil {
		return nil, errors.New("glamour: the spec has no stream section")
	}
	if cfg.Masquerade == nil {
		return nil, errors.New("glamour: a stream server needs a masquerade")
	}
	k, err := p.deriveKeys(cfg.Env.Key)
	if err != nil {
		return nil, err
	}
	tagKey, err := streamTagKey(k.master, c.info, c.epochS)
	if err != nil {
		return nil, err
	}
	s := &StreamServer{p: p, env: cfg.Env, masq: cfg.Masquerade, tagKey: tagKey, unix: func() int64 { return time.Now().UnixNano() }}
	if cfg.Env.Clock != nil {
		clk, ws := cfg.Env.Clock, cfg.Env.WallStart
		s.unix = func() int64 { return ws + clk() }
	}
	for i, f := range c.fields[sideClient] {
		s.need += f.width
		if f.kind == sfTag {
			s.tag = i
			break
		}
	}
	bootID := cfg.BootID
	if bootID == nil {
		bootID = streamBootID
	}
	boot, bootErr := bootID()
	if s.replay, err = openStreamReplay(cfg.StateDir, boot, bootErr, c.classify.ReplayPerEpoch, s.epoch(), streamUnitsID(c.epochS, tagKey), cfg.Logf); err != nil {
		return nil, err
	}
	return s, nil
}

// Close releases the replay cache's files and the lock on StateDir. Later
// openings are spliced; connections already served carry on.
func (s *StreamServer) Close() error {
	s.replay.close()
	return nil
}

func (s *StreamServer) epoch() int64 { return s.unix() / 1e9 / s.p.stream.epochS }

// Accept classifies conn, just accepted, from its opening, and serves or
// splices it (§18.6). It reads the opening through the client's tag under
// the spec's classify deadlines: accept_ms from the call, and deadline_ms
// from the first byte, which it sets as conn's read deadline and clears
// before it returns.
//
// It serves a connection whose tag checks out for the server's epoch or
// the one either side, and whose opening the replay cache hasn't seen,
// once the cache has recorded it. It returns the framed stream, whose
// handshake runs on the first Read or Write, or on Handshake; its bytes
// are the inner protocol's. As with crypto/tls, the caller bounds the
// handshake with conn's deadlines (StreamPeerTimeout, as Core does), and
// a failure closes conn and wraps ErrStreamHandshake. The stream has
// CloseWrite exactly when conn does.
//
// Anything else (a bad tag, a short or late opening, a replay, a full
// cache, or the hold after a reboot) it splices: it hands conn and the
// bytes it read to the masquerade, waits for the splice to end, and
// returns an error wrapping ErrStreamSpliced; so it does when a read
// deadline can't be set, with what it read by then. A read error other
// than a deadline or the end of the stream closes conn and is returned.
func (s *StreamServer) Accept(conn net.Conn) (net.Conn, error) {
	prefix, err := s.readOpening(conn, time.Now())
	var served net.Conn
	switch {
	case err == nil:
		served = s.classify(conn, prefix)
	case !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, errStreamNoDeadline) && err != io.EOF:
		conn.Close()
		return nil, fmt.Errorf("glamour: reading the stream opening: %w", err)
	}
	// This fails only once the connection is closed, which its next I/O
	// reports.
	conn.SetReadDeadline(time.Time{})
	if served != nil {
		return served, nil
	}
	if err := s.masq.Splice(conn, prefix); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStreamSpliced, err)
	}
	return nil, ErrStreamSpliced
}

// errStreamNoDeadline: the opening's read deadline couldn't be set, so the
// read ended there rather than risk waiting forever. Like a deadline that
// passes, it splices what was read.
var errStreamNoDeadline = errors.New("glamour: the stream opening's read deadline couldn't be set")

// readOpening reads the client's fields through its tag. A real BIP324
// initiator that sends less waits for the responder, so only the
// deadlines end the read: accept_ms after start, and deadline_ms after the
// first byte. It returns what it read with the error.
func (s *StreamServer) readOpening(conn net.Conn, start time.Time) ([]byte, error) {
	k := s.p.stream.classify
	acceptBy := start.Add(time.Duration(k.AcceptMS) * time.Millisecond)
	// A read with no deadline could wait forever, so a deadline that
	// can't be set ends the read, with what it has.
	if err := conn.SetReadDeadline(acceptBy); err != nil {
		return nil, fmt.Errorf("%w: %w", errStreamNoDeadline, err)
	}
	buf := make([]byte, s.need)
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		if n == 0 && m > 0 {
			if by := time.Now().Add(time.Duration(k.DeadlineMS) * time.Millisecond); by.Before(acceptBy) {
				if err := conn.SetReadDeadline(by); err != nil {
					return buf[:m], fmt.Errorf("%w: %w", errStreamNoDeadline, err)
				}
			}
		}
		n += m
		if err != nil && n < len(buf) {
			return buf[:n], err
		}
	}
	return buf, nil
}

// classify checks the opening's tag and the replay cache, and returns the
// served stream, or nil to splice.
func (s *StreamServer) classify(conn net.Conn, prefix []byte) net.Conn {
	c := s.p.stream
	fs := c.fields[sideClient]
	fields := make([][]byte, s.tag+1)
	off := 0
	for i := range fields {
		fields[i] = prefix[off : off+fs[i].width]
		off += fs[i].width
	}
	now := s.epoch()
	got, under := fields[s.tag], int64(0)
	ok := 0
	for d := int64(-1); d <= 1; d++ {
		m := hmac.Equal(streamTag(s.tagKey, &fs[s.tag], fields, now+d), got)
		if m {
			under = now + d
			ok = 1
		}
	}
	if ok == 0 {
		return nil
	}
	if !s.replay.admit(streamFingerprint(&fs[s.tag], fields), under, now) {
		return nil
	}
	sc, err := s.newServed(conn, prefix)
	if err != nil {
		return nil
	}
	if _, ok := conn.(interface{ CloseWrite() error }); ok {
		return halfCloseFramed{sc}
	}
	return sc
}

// streamFingerprint is an opening's replay identity: the first 16 bytes of
// SHA-256 over the bytes the tag authenticates, its covered fields in
// order without the epoch. Layouts that cover the same bytes, as r_c[64]
// and r_c[32] with pad[32], share it, so a reload between them can't serve
// a captured opening again; a layout that covers other bytes changes the
// tag too.
func streamFingerprint(tag *sfield, fields [][]byte) streamReplayKey {
	h := sha256.New()
	for _, in := range tag.over {
		if in >= 0 {
			h.Write(fields[in])
		}
	}
	return streamReplayKey(h.Sum(nil)[:16])
}

// newServed returns the server's stream for conn, with the client's
// opening, read and classified, taken in.
func (s *StreamServer) newServed(conn net.Conn, prefix []byte) (*streamConn, error) {
	env := s.env
	if env.Seed != nil {
		seed := *env.Seed
		binary.LittleEndian.PutUint64(seed[24:], s.conns.Add(1))
		env.Seed = &seed
	}
	sc, err := s.p.newStreamConn(conn, env, sideServer)
	if err != nil {
		return nil, err
	}
	sc.unix = s.unix
	sc.classified = true
	sc.rbuf = bytes.Clone(prefix)
	if err := sc.recvTo(s.tag); err != nil {
		return nil, err
	}
	return sc, nil
}
