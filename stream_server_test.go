package glamour

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// spliceRec is a masquerade that records what it is handed and closes it.
type spliceRec struct {
	mu       sync.Mutex
	prefixes [][]byte
	at       []time.Time
}

func (m *spliceRec) Splice(conn net.Conn, prefix []byte) error {
	m.mu.Lock()
	m.prefixes = append(m.prefixes, bytes.Clone(prefix))
	m.at = append(m.at, time.Now())
	m.mu.Unlock()
	return conn.Close()
}

func (m *spliceRec) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.prefixes)
}

// streamClock is a wall clock a test moves.
type streamClock struct{ off atomic.Int64 }

func (c *streamClock) env(seed byte) Env {
	e := streamEnv(seed, streamWall)
	e.Clock = func() int64 { return c.off.Load() }
	return e
}

func (c *streamClock) epochs(n int64) { c.off.Add(n * 600 * 1e9) }

type serverOpts struct {
	env  Env
	dir  string
	boot string
	masq StreamMasquerade
}

func newTestServer(t *testing.T, p *Program, o serverOpts) *StreamServer {
	t.Helper()
	if o.env.Key == nil {
		o.env = streamEnv(50, streamWall)
	}
	if o.boot == "" {
		o.boot = "boot-a"
	}
	if o.masq == nil {
		o.masq = &spliceRec{}
	}
	if o.dir != "" {
		// A directory a past run left, so the server needn't hold.
		if _, err := os.Stat(filepath.Join(o.dir, streamBootFile)); errors.Is(err, os.ErrNotExist) {
			seedStateDir(t, o.dir, o.boot, testUnitsID(t, p, o.env.Key), p.stream.classify.ReplayPerEpoch, (o.env.WallStart+o.env.Clock())/1e9/p.stream.epochS)
		}
	}
	srv, err := p.NewStreamServer(StreamServerConfig{Env: o.env, Masquerade: o.masq, StateDir: o.dir, BootID: func() (string, error) { return o.boot, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

// testUnitsID is the streamUnitsID a server of p under key keeps.
func testUnitsID(t *testing.T, p *Program, key []byte) string {
	t.Helper()
	k, err := p.deriveKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := streamTagKey(k.master, p.stream.info, p.stream.epochS)
	if err != nil {
		t.Fatal(err)
	}
	return streamUnitsID(p.stream.epochS, tk)
}

// seedStateDir writes the boot file a past run of boot would have left at
// epoch high, with no hold.
func seedStateDir(t *testing.T, dir, boot, units string, perEpoch int, high int64) {
	t.Helper()
	writeTestBoot(t, dir, boot, units, perEpoch, 0, high, streamClean)
}

// writeTestBoot writes a boot file.
func writeTestBoot(t *testing.T, dir, boot, units string, perEpoch int, hold, high int64, state string) {
	t.Helper()
	body := fmt.Sprintf("%s\n%s\n%d\n%d\n\n%s\n%d\n%s\n", streamBootMagic, boot, hold, high, units, perEpoch, state)
	if err := os.WriteFile(filepath.Join(dir, streamBootFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

type accepted struct {
	c   net.Conn
	err error
}

func acceptAsync(srv *StreamServer, conn net.Conn) chan accepted {
	ch := make(chan accepted, 1)
	go func() {
		c, err := srv.Accept(conn)
		ch <- accepted{c, err}
	}()
	return ch
}

// servedPair runs a client through WrapStream against srv.Accept over
// pipe, and returns both once the server has classified the client.
func servedPair(t *testing.T, p *Program, srv *StreamServer, ce Env, pipe func() (net.Conn, net.Conn)) (net.Conn, net.Conn, *recorder, *recorder) {
	t.Helper()
	a, b := pipe()
	cw, sw := &recorder{Conn: a}, &recorder{Conn: b}
	var sconn net.Conn = sw
	if _, ok := b.(*net.TCPConn); ok {
		sconn = halfCloseRecorder{sw}
	}
	c, err := p.WrapStream(cw, ce)
	if err != nil {
		t.Fatal(err)
	}
	ch := acceptAsync(srv, sconn)
	go c.(interface{ Handshake() error }).Handshake()
	r := <-ch
	if r.err != nil {
		t.Fatalf("accept: %v", r.err)
	}
	t.Cleanup(func() { c.Close(); r.c.Close() })
	return c, r.c, cw, sw
}

type halfCloseRecorder struct{ *recorder }

func (h halfCloseRecorder) CloseWrite() error { return h.Conn.(*net.TCPConn).CloseWrite() }

func netPipe() (net.Conn, net.Conn) { return net.Pipe() }

// TestStreamServerGolden checks the served side's wire image against
// §18.3's sizes and keys derived here, and that it is byte for byte what
// the server-side codec G5a's tests check writes from the same seed.
func TestStreamServerGolden(t *testing.T) {
	p := streamProg(t, nil)
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
	c, s, cw, sw := servedPair(t, p, srv, streamEnv(1, streamWall), netPipe)
	done := echo(s)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo: %q %v", got, err)
	}
	c.Close()
	<-done

	w, sv := cw.writes, sw.writes
	rc, rs := w[0][:64], sv[0][:64]
	ref := streamRefKeys(t, "glamour/bip324-like", rc, rs)
	gs := len(sv[0]) - 64 - 16 - 20
	if gs < 0 || gs > 4095 || !bytes.Equal(sv[0][64+gs:64+gs+16], ref.term[sideServer]) {
		t.Fatalf("server flight %d bytes", len(sv[0]))
	}
	if hdr, body, n := ref.open(t, sideServer, 0, sv[0][64+gs+16:], sv[0][64:64+gs]); hdr != 0 || len(body) != 0 || n != 20 {
		t.Fatalf("server version record: %x %x %d", hdr, body, n)
	}
	off := 0
	for i, want := range []int{115, 13, 13, 13} {
		_, body, n := ref.open(t, sideServer, uint64(1+i), sv[1][off:], nil)
		if len(body) != want {
			t.Fatalf("server opening record %d: %d bytes", i, len(body))
		}
		off += n
	}
	if _, body, _ := ref.open(t, sideServer, 5, sv[2], nil); string(body) != "hello" {
		t.Fatalf("echoed record %q", body)
	}

	// The same client against the codec as G5a's tests drive it, seeded
	// as the server seeds its first connection, writes the same bytes.
	seed := [32]byte{50}
	binary.LittleEndian.PutUint64(seed[24:], 1)
	se := streamEnv(0, streamWall)
	se.Seed = &seed
	c2, s2, cw2, sw2 := streamPair(t, p, p, streamEnv(1, streamWall), se)
	done = echo(s2)
	c2.Write([]byte("hello"))
	io.ReadFull(c2, got)
	c2.Close()
	<-done
	for i := range 3 {
		if !bytes.Equal(sw2.writes[i], sv[i]) || !bytes.Equal(cw2.writes[i], w[i]) {
			t.Fatalf("write %d differs from G5a's server", i)
		}
	}
}

// TestStreamServerRoundTrip carries data both ways at every record size
// boundary, over a pipe and over TCP.
func TestStreamServerRoundTrip(t *testing.T) {
	for _, maxc := range []int{100, 16384} {
		p := streamProg(t, func(s *Spec) {
			s.Stream.Records.MaxContents = maxc
			s.Stream.Opening[0].Records = []int{min(115, maxc)}
			s.Stream.Opening[1].Records = []int{min(115, maxc), 13, 13, 13}
		})
		for name, pipe := range map[string]func() (net.Conn, net.Conn){
			"pipe": netPipe,
			"tcp":  func() (net.Conn, net.Conn) { a, b := tcpPair(t); return a, b },
		} {
			srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
			c, s, _, _ := servedPair(t, p, srv, streamEnv(3, streamWall), pipe)
			done := echo(s)
			var sizes []int
			for _, k := range []int{0, 1, 2, 3} {
				for _, d := range []int{-1, 0, 1} {
					if n := k*maxc + d; n >= 0 {
						sizes = append(sizes, n)
					}
				}
			}
			sizes = append(sizes, streamWriteBatch-1, streamWriteBatch, streamWriteBatch+1, 3*streamWriteBatch+7)
			var sent []byte
			got := make(chan []byte)
			total := 0
			for _, n := range sizes {
				total += n
			}
			go func() {
				all := make([]byte, total)
				_, err := io.ReadFull(c, all)
				if err != nil {
					all = nil
				}
				got <- all
			}()
			r := rand.New(rand.NewPCG(1, uint64(maxc)))
			for _, n := range sizes {
				b := make([]byte, n)
				for i := range b {
					b[i] = byte(r.Uint32())
				}
				if k, err := c.Write(b); err != nil || k != n {
					t.Fatalf("%s %d: write %d: %d %v", name, maxc, n, k, err)
				}
				sent = append(sent, b...)
			}
			if all := <-got; !bytes.Equal(all, sent) {
				t.Fatalf("%s %d: got %d bytes back, sent %d", name, maxc, len(all), len(sent))
			}
			c.Close()
			<-done
		}
	}
}

// clientOpening returns a client's opening flight.
func clientOpening(t *testing.T, p *Program, env Env) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c, err := p.WrapStream(a, env)
	if err != nil {
		t.Fatal(err)
	}
	go c.Write([]byte("x"))
	buf := make([]byte, 8192)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// probe sends b on a fresh connection to srv, then waits, and returns
// what Accept returned.
func probe(t *testing.T, srv *StreamServer, b []byte, closeAfter bool) accepted {
	t.Helper()
	a, s := net.Pipe()
	t.Cleanup(func() { a.Close(); s.Close() })
	ch := acceptAsync(srv, s)
	if len(b) > 0 {
		go func() {
			a.Write(b)
			if closeAfter {
				a.Close()
			}
		}()
	} else if closeAfter {
		a.Close()
	}
	go io.Copy(io.Discard, a)
	select {
	case r := <-ch:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("Accept didn't return")
	}
	return accepted{}
}

// TestStreamServerProbers checks everything but a fresh opening with a
// valid tag goes to the masquerade, with the bytes read, never served.
func TestStreamServerProbers(t *testing.T) {
	p := streamProg(t, nil)
	need := 64 + 32
	garbage := make([]byte, 300)
	newPRNG([32]byte{60}).fill(garbage)
	good := clientOpening(t, p, streamEnv(61, streamWall))
	wrongKey := streamEnv(62, streamWall)
	wrongKey.Key = bytes.Repeat([]byte{7}, 32)
	for _, tc := range []struct {
		name   string
		send   []byte
		close  bool
		prefix []byte
		wait   time.Duration // the least time to the splice
	}{
		{"garbage", garbage, false, garbage[:need], 0},
		{"truncated opening", good[:50], false, good[:50], 50 * time.Millisecond},
		{"truncated opening, closed", good[:10], true, good[:10], 0},
		{"nothing", nil, false, nil, 300 * time.Millisecond},
		{"nothing, closed", nil, true, nil, 0},
		{"two epochs late", clientOpening(t, p, streamEnv(63, streamWall-1200e9)), false, nil, 0},
		{"two epochs early", clientOpening(t, p, streamEnv(64, streamWall+1200e9)), false, nil, 0},
		{"wrong key", clientOpening(t, p, wrongKey), false, nil, 0},
		{"tag flipped", append(append(bytes.Clone(good[:95]), good[95]^1), good[96:]...), false, nil, 0},
		{"opening bytes flipped", append([]byte{good[0] ^ 1}, good[1:]...), false, nil, 0},
	} {
		m := &spliceRec{}
		srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), masq: m})
		start := time.Now()
		r := probe(t, srv, tc.send, tc.close)
		if r.c != nil || !errors.Is(r.err, ErrStreamSpliced) || m.count() != 1 {
			t.Fatalf("%s: served %v, err %v, splices %d", tc.name, r.c != nil, r.err, m.count())
		}
		want := tc.prefix
		if want == nil && len(tc.send) >= need {
			want = tc.send[:need]
		}
		if !bytes.Equal(m.prefixes[0], want) {
			t.Fatalf("%s: prefix %d bytes, want %d", tc.name, len(m.prefixes[0]), len(want))
		}
		if el := m.at[0].Sub(start); el < tc.wait || el > tc.wait+400*time.Millisecond {
			t.Fatalf("%s: spliced after %v, want about %v", tc.name, el, tc.wait)
		}
	}
	// A valid opening, then its replay.
	m := &spliceRec{}
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), masq: m})
	if r := probe(t, srv, good, false); r.c == nil || r.err != nil {
		t.Fatalf("valid opening: %v", r.err)
	}
	if r := probe(t, srv, good, false); r.c != nil || !errors.Is(r.err, ErrStreamSpliced) || !bytes.Equal(m.prefixes[0], good[:need]) {
		t.Fatalf("replay: served %v, %v", r.c != nil, r.err)
	}
}

// TestStreamServerEpochs checks the tag checks out for the server's epoch
// and the one either side, and no further.
func TestStreamServerEpochs(t *testing.T) {
	p := streamProg(t, nil)
	mid := streamWall - streamWall%600e9 + 300e9
	for d, ok := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), env: streamEnv(70, mid)})
		r := probe(t, srv, clientOpening(t, p, streamEnv(71, mid+d*600e9)), false)
		if (r.c != nil) != ok {
			t.Fatalf("client %d epochs off: served %v, %v", d, r.c != nil, r.err)
		}
	}
}

func openingKey(b []byte) streamReplayKey {
	s := sha256.Sum256(b[:64])
	return streamReplayKey(s[:16])
}

// TestStreamReplayBuckets checks openings are kept by the epoch their tag
// checked out under, as long as it can check out, and a full bucket fails
// closed.
func TestStreamReplayBuckets(t *testing.T) {
	dir := t.TempDir()
	seedStateDir(t, dir, "b", "id", 2, 100)
	r, err := openStreamReplay(dir, "b", nil, 2, 100, "id", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	k := func(i byte) streamReplayKey { return streamReplayKey{i} }
	// A tag for 101, arriving in 100, is still valid in 102.
	if !r.admit(k(1), 101, 100) {
		t.Fatal("fresh opening refused")
	}
	// Outside the window, nothing is admitted.
	if r.admit(k(2), 98, 100) || r.admit(k(2), 102, 100) {
		t.Fatal("tag epoch outside the window admitted")
	}
	if r.admit(k(1), 101, 100) || r.admit(k(1), 101, 102) {
		t.Fatal("replay within the tag's life admitted")
	}
	// Bucket 101 holds k(1); a second fills it.
	if !r.admit(k(3), 101, 101) || r.admit(k(4), 101, 101) {
		t.Fatal("full bucket didn't fail closed")
	}
	if !r.admit(k(4), 102, 101) {
		t.Fatal("another bucket refused")
	}
	// At 103, bucket 101 can't be accepted, so it is dropped, file and all.
	r.admit(k(9), 103, 103)
	if _, ok := r.buckets[101]; ok {
		t.Fatal("bucket 101 kept past its life")
	}
	if _, err := os.Stat(r.bucketPath(101)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bucket 101's file: %v", err)
	}
	if _, ok := r.buckets[102]; !ok {
		t.Fatal("bucket 102 dropped while live")
	}
}

// TestStreamReplayRestart checks the cache survives a process restart,
// and a reboot, an unreadable file, no directory or no boot ID holds
// serving until three epochs past the start.
func TestStreamReplayRestart(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	good := clientOpening(t, p, clk.env(81))
	if r := probe(t, srv, good, false); r.c == nil {
		t.Fatalf("first start: %v", r.err)
	}
	srv.Close()

	// Same boot: the replay is remembered, and serving goes on.
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if r := probe(t, srv, good, false); r.c != nil {
		t.Fatal("replay served after a restart")
	}
	if r := probe(t, srv, clientOpening(t, p, clk.env(82)), false); r.c == nil {
		t.Fatalf("fresh opening after a restart: %v", r.err)
	}
	srv.Close()

	held := func(name string, srv *StreamServer, seed byte) {
		t.Helper()
		for i := range 3 {
			if r := probe(t, srv, clientOpening(t, p, clk.env(seed+byte(i))), false); r.c != nil {
				t.Fatalf("%s: served %d epochs after the start", name, i)
			}
			clk.epochs(1)
		}
		if r := probe(t, srv, clientOpening(t, p, clk.env(seed+3)), false); r.c == nil {
			t.Fatalf("%s: not served three epochs after the start: %v", name, r.err)
		}
	}
	// A reboot: held through E+2, served at E+3.
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80), boot: "boot-b"})
	held("reboot", srv, 90)
	srv.Close()

	// A restart during the hold keeps it.
	clk.epochs(5)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80), boot: "boot-c"})
	srv.Close()
	clk.epochs(1)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80), boot: "boot-c"})
	if r := probe(t, srv, clientOpening(t, p, clk.env(100)), false); r.c != nil {
		t.Fatal("hold lost across a restart")
	}
	clk.epochs(2)
	if r := probe(t, srv, clientOpening(t, p, clk.env(101)), false); r.c == nil {
		t.Fatalf("hold outlasted E+3: %v", r.err)
	}
	srv.Close()

	// A bucket that can't be read.
	clk.epochs(1)
	files, _ := filepath.Glob(filepath.Join(dir, streamBucketPrefix+"*"))
	if len(files) == 0 {
		t.Fatal("no bucket files")
	}
	if err := os.WriteFile(files[len(files)-1], []byte("glamour-stream-replay v1 boot-c\nshort"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80), boot: "boot-c"})
	held("bad bucket", srv, 110)
	srv.Close()

	// No directory, and no boot ID.
	srv = newTestServer(t, p, serverOpts{env: clk.env(80)})
	held("no directory", srv, 120)
	srv2, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: t.TempDir(), BootID: func() (string, error) { return "", errors.New("none") }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	held("no boot ID", srv2, 130)
}

// TestStreamServerFullBucket checks a full bucket splices.
func TestStreamServerFullBucket(t *testing.T) {
	p := streamProg(t, func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 2 })
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
	for i, want := range []bool{true, true, false} {
		if r := probe(t, srv, clientOpening(t, p, streamEnv(byte(140+i), streamWall)), false); (r.c != nil) != want {
			t.Fatalf("opening %d: served %v", i, r.c != nil)
		}
	}
}

// TestStreamServerHandshakeDeadline checks the caller's deadline bounds
// the served handshake, with a timeout error.
func TestStreamServerHandshakeDeadline(t *testing.T) {
	p := streamProg(t, nil)
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	go func() {
		a.Write(clientOpening(t, p, streamEnv(150, streamWall)))
		io.Copy(io.Discard, a) // and never sends its terminator
	}()
	c, err := srv.Accept(b)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	err = c.(interface{ Handshake() error }).Handshake()
	var ne net.Error
	if !errors.Is(err, ErrStreamHandshake) || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("handshake: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, ErrStreamHandshake) {
		t.Fatalf("after: %v", err)
	}
}

// TestStreamServerCloseWrite checks a served stream half-closes over TCP,
// and not before its handshake.
func TestStreamServerCloseWrite(t *testing.T) {
	p := streamProg(t, nil)
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
	a, b := tcpPair(t)
	c, _ := p.WrapStream(a, streamEnv(160, streamWall))
	go c.(interface{ Handshake() error }).Handshake()
	s, err := srv.Accept(b)
	if err != nil {
		t.Fatal(err)
	}
	hc, ok := s.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("no CloseWrite over TCP")
	}
	if err := hc.CloseWrite(); !errors.Is(err, errStreamEarlyCloseWrite) {
		t.Fatalf("CloseWrite before the handshake: %v", err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	s.SetDeadline(time.Now().Add(3 * time.Second))
	go func() {
		c.Write([]byte("up"))
		c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	up, err := io.ReadAll(s)
	if err != nil || string(up) != "up" {
		t.Fatalf("server read %q %v", up, err)
	}
	s.Write([]byte("down"))
	if err := hc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after CloseWrite: %v", err)
	}
	down, err := io.ReadAll(c)
	if err != nil || string(down) != "down" {
		t.Fatalf("client read %q %v", down, err)
	}
}

// TestStreamServerConcurrent accepts many connections at once over TCP,
// half of them replays of one opening, of which exactly one is served.
func TestStreamServerConcurrent(t *testing.T) {
	p := streamProg(t, nil)
	m := &spliceRec{}
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), masq: m})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var served atomic.Int32
	var wg sync.WaitGroup
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := srv.Accept(conn)
				if err != nil {
					return
				}
				served.Add(1)
				s.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1<<16)
				for {
					n, err := s.Read(buf)
					if err != nil {
						s.Close()
						return
					}
					s.Write(buf[:n])
				}
			}()
		}
	}()
	replay := clientOpening(t, p, streamEnv(170, streamWall))
	var cw sync.WaitGroup
	errs := make(chan error, 40)
	for i := range 20 {
		cw.Add(2)
		go func() {
			defer cw.Done()
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			conn.Write(replay)
			io.Copy(io.Discard, conn)
		}()
		go func() {
			defer cw.Done()
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				errs <- err
				return
			}
			c, _ := p.WrapStream(conn, streamEnv(byte(i), streamWall))
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := bytes.Repeat([]byte{byte(i)}, 40000+i)
			go c.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				errs <- fmt.Errorf("client %d: %v", i, err)
			}
		}()
	}
	cw.Wait()
	l.Close()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if served.Load() != 21 || m.count() != 19 {
		t.Fatalf("served %d, spliced %d; want 21 and 19", served.Load(), m.count())
	}
}

// fakeNode is a fake upstream that answers name, then echoes, and reports
// when its peer half-closes.
func fakeNode(t *testing.T, name string) (string, chan []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan []byte, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte(name + ":"))
				b, _ := io.ReadAll(c) // until the peer half-closes
				c.Write(b)
				got <- b
			}()
		}
	}()
	return l.Addr().String(), got
}

// TestStreamServerDialSplice runs probers through a server with a dial
// masquerade: the node gets every byte they sent, in order, and their
// half-close, and they get its replies.
func TestStreamServerDialSplice(t *testing.T) {
	p := streamProg(t, nil)
	addr, got := fakeNode(t, "node")
	m, err := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), masq: m})
	for _, n := range []int{5000, 40, 0} {
		a, b := tcpPair(t)
		ch := acceptAsync(srv, b)
		sent := make([]byte, n)
		newPRNG([32]byte{byte(n)}).fill(sent)
		a.SetDeadline(time.Now().Add(3 * time.Second))
		a.Write(sent)
		if n < 96 {
			time.Sleep(400 * time.Millisecond) // past the classify deadlines
		}
		a.CloseWrite()
		back, err := io.ReadAll(a)
		if err != nil || !bytes.Equal(back, append([]byte("node:"), sent...)) {
			t.Fatalf("%d bytes: back %d bytes, %v", n, len(back), err)
		}
		if b := <-got; !bytes.Equal(b, sent) {
			t.Fatalf("%d bytes: node got %d", n, len(b))
		}
		if r := <-ch; r.c != nil || !errors.Is(r.err, ErrStreamSpliced) {
			t.Fatalf("%d bytes: %v", n, r.err)
		}
	}
}

// TestDialMasqueradeChoice checks a peer's every connection goes to the
// same upstream, by its address and not its port, and peers spread.
func TestDialMasqueradeChoice(t *testing.T) {
	m, err := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{"a:1", "b:1", "c:1"}, Seed: []byte("seed")})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range 64 {
		ip := fmt.Sprintf("192.0.2.%d", i)
		first := m.upstream(&net.TCPAddr{IP: net.ParseIP(ip), Port: 1000})
		for port := 1001; port < 1010; port++ {
			if u := m.upstream(&net.TCPAddr{IP: net.ParseIP(ip), Port: port}); u != first {
				t.Fatalf("%s: port %d went to %s, not %s", ip, port, u, first)
			}
		}
		// The same address as IPv4-mapped IPv6 is the same peer.
		if u := m.upstream(&net.TCPAddr{IP: net.ParseIP("::ffff:" + ip), Port: 9}); u != first {
			t.Fatalf("%s mapped went to %s", ip, u)
		}
		seen[first] = true
	}
	if len(seen) != 3 {
		t.Fatalf("64 peers reached %d upstreams", len(seen))
	}
	m2, _ := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{"a:1", "b:1", "c:1"}, Seed: []byte("seed")})
	if a := (&net.TCPAddr{IP: net.ParseIP("198.51.100.7"), Port: 1}); m.upstream(a) != m2.upstream(a) {
		t.Fatal("same seed, different choice")
	}
	if _, err := NewDialMasquerade(DialMasqueradeConfig{}); err == nil {
		t.Fatal("no upstreams accepted")
	}
	// A splice whose dial fails closes the connection.
	m3, _ := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{"x:1"}, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("refused")
	}})
	a, b := net.Pipe()
	if err := m3.Splice(b, []byte("x")); err == nil {
		t.Fatal("failed dial: no error")
	}
	if _, err := a.Write([]byte("y")); err == nil {
		t.Fatal("connection left open")
	}
}

// TestTransparentMasquerade checks the splice binds the prober's own
// address and port, in its family, and needs Linux and a mark.
func TestTransparentMasquerade(t *testing.T) {
	m := &TransparentMasquerade{cfg: TransparentMasqueradeConfig{Upstream: "10.9.0.2:8333", Mark: 7}}
	for from, want := range map[string]string{
		"203.0.113.5:40001":        "tcp4 203.0.113.5:40001",
		"[::ffff:203.0.113.5]:443": "tcp4 203.0.113.5:443",
		"[2001:db8::1]:51000":      "tcp6 [2001:db8::1]:51000",
	} {
		ap := netipMust(t, from)
		d, network, err := m.dialer(net.TCPAddrFromAddrPort(ap))
		if err != nil || network+" "+d.LocalAddr.String() != want || d.Control == nil {
			t.Fatalf("%s: %s %v %v", from, network, d, err)
		}
	}
	if _, _, err := m.dialer(pipeAddr{}); err == nil {
		t.Fatal("a non-IP peer accepted")
	}
	_, err := NewTransparentMasquerade(TransparentMasqueradeConfig{Upstream: "10.9.0.2:8333", Mark: 7})
	if transparentSupported != (err == nil) {
		t.Fatalf("NewTransparentMasquerade: %v", err)
	}
	if transparentSupported {
		if _, err := NewTransparentMasquerade(TransparentMasqueradeConfig{Upstream: "10.9.0.2:8333"}); err == nil {
			t.Fatal("no mark accepted")
		}
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

func netipMust(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

// TestStreamBootID checks this host has a boot ID, stable across reads.
func TestStreamBootID(t *testing.T) {
	a, err := streamBootID()
	if err != nil {
		t.Skipf("no boot ID here: %v", err)
	}
	if b, _ := streamBootID(); a == "" || a != b {
		t.Fatalf("boot IDs %q and %q", a, b)
	}
}

// TestStreamServerConfig checks the server's preconditions.
func TestStreamServerConfig(t *testing.T) {
	p := streamProg(t, nil)
	if _, err := p.NewStreamServer(StreamServerConfig{Env: streamEnv(1, streamWall)}); err == nil {
		t.Fatal("no masquerade accepted")
	}
	if _, err := p.NewStreamServer(StreamServerConfig{Masquerade: &spliceRec{}}); err == nil {
		t.Fatal("no key accepted")
	}
	q, _ := CompileJSON([]byte(`{"shaping":1}`), CompileOptions{})
	if _, err := q.NewStreamServer(StreamServerConfig{Env: streamEnv(1, streamWall), Masquerade: &spliceRec{}}); err == nil {
		t.Fatal("a spec with no stream section accepted")
	}
}

// servedAt probes srv with a fresh opening at the clock's time.
func servedAt(t *testing.T, p *Program, srv *StreamServer, clk *streamClock, seed byte) bool {
	t.Helper()
	return probe(t, srv, clientOpening(t, p, clk.env(seed)), false).c != nil
}

// TestStreamReplayHoldBeforeRemoval checks an untrusted start makes its
// hold durable before it removes a bucket, so a start that fails between
// the two still holds the next time.
func TestStreamReplayHoldBeforeRemoval(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("first start didn't serve")
	}
	srv.Close()
	files, _ := filepath.Glob(filepath.Join(dir, streamBucketPrefix+"*"))
	if len(files) != 1 {
		t.Fatalf("%d bucket files", len(files))
	}
	os.WriteFile(files[0], []byte("glamour-stream-replay v1 boot-a\nshort"), 0o600)
	// The boot file can't be replaced, so this start fails.
	tmp := filepath.Join(dir, streamBootFile+".tmp")
	os.Mkdir(tmp, 0o700)
	if _, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }}); err == nil {
		t.Fatal("start with an unwritable boot file succeeded")
	}
	os.Remove(tmp)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served after a failed untrusted start")
	}
}

// TestStreamReplayClockBack checks a clock that steps back serves nothing
// until it is within an epoch of the latest it showed, even across a
// restart, and never serves an opening whose bucket went while it was
// ahead.
func TestStreamReplayClockBack(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	good := clientOpening(t, p, clk.env(81))
	if probe(t, srv, good, false).c == nil {
		t.Fatal("first opening not served")
	}
	clk.epochs(5)
	if !servedAt(t, p, srv, &clk, 82) {
		t.Fatal("not served five epochs on")
	}
	clk.epochs(-5)
	if probe(t, srv, good, false).c != nil {
		t.Fatal("replay served after the clock stepped back")
	}
	if servedAt(t, p, srv, &clk, 83) {
		t.Fatal("served five epochs behind the high-water mark")
	}
	// Two epochs behind, not even a tag for high-water - 1 is served.
	clk.epochs(3)
	ahead := clk.env(87)
	ahead.WallStart += 600e9
	if probe(t, srv, clientOpening(t, p, ahead), false).c != nil {
		t.Fatal("served two epochs behind the high-water mark")
	}
	clk.epochs(1)
	if !servedAt(t, p, srv, &clk, 84) {
		t.Fatal("not served an epoch behind the high-water mark")
	}
	srv.Close()

	// A tag for an epoch below high-water - 1 is never served, though the
	// clock is back within an epoch of it: its bucket went.
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	old := clientOpening(t, p, clk.env(88))
	if probe(t, srv, old, false).c == nil {
		t.Fatal("not served")
	}
	clk.epochs(2)
	if !servedAt(t, p, srv, &clk, 89) {
		t.Fatal("not served two epochs on")
	}
	clk.epochs(-1)
	if probe(t, srv, old, false).c != nil {
		t.Fatal("replay of a dropped bucket served")
	}
	clk.epochs(-1)
	srv.Close()

	// A forward step, a restart, and the clock put back.
	clk.epochs(3)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 85) {
		t.Fatal("not served after the forward step")
	}
	srv.Close()
	clk.epochs(-7)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 86) {
		t.Fatal("served after a restart behind the high-water mark")
	}
	srv.Close()

	// The high-water mark a run reaches is saved as it moves, not only at
	// the start.
	dir2 := t.TempDir()
	srv = newTestServer(t, p, serverOpts{dir: dir2, env: clk.env(80)})
	clk.epochs(5)
	if !servedAt(t, p, srv, &clk, 92) {
		t.Fatal("not served five epochs on")
	}
	srv.Close()
	clk.epochs(-5)
	srv = newTestServer(t, p, serverOpts{dir: dir2, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 93) {
		t.Fatal("served after a restart behind a high-water mark reached in the run")
	}
}

// TestStreamReplayRecordsWhileHeld checks an opening spliced during the
// hold is recorded, so its replay after the hold is spliced too.
func TestStreamReplayRecordsWhileHeld(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)}).Close()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80), boot: "boot-b"})
	clk.epochs(2)
	x := clientOpening(t, p, clk.env(90))
	if probe(t, srv, x, false).c != nil {
		t.Fatal("served during the hold")
	}
	clk.epochs(1)
	if probe(t, srv, x, false).c != nil {
		t.Fatal("an opening spliced during the hold served after it")
	}
	if !servedAt(t, p, srv, &clk, 91) {
		t.Fatal("not served after the hold")
	}
}

// TestStreamStateLock checks one server at a time holds a state directory.
func TestStreamStateLock(t *testing.T) {
	p := streamProg(t, nil)
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir})
	cfg := StreamServerConfig{Env: streamEnv(50, streamWall), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }}
	if _, err := p.NewStreamServer(cfg); !errors.Is(err, errStreamStateInUse) {
		t.Fatalf("second server on the directory: %v", err)
	}
	srv.Close()
	srv2, err := p.NewStreamServer(cfg)
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	srv2.Close()
}

// TestStreamReplayFreshDirHolds checks a directory with no boot file, a
// first start or a wiped one, holds until three epochs past the start.
func TestStreamReplayFreshDirHolds(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	srv, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: t.TempDir(), BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for i := range 3 {
		if servedAt(t, p, srv, &clk, byte(100+i)) {
			t.Fatalf("fresh directory served %d epochs after the start", i)
		}
		clk.epochs(1)
	}
	if !servedAt(t, p, srv, &clk, 103) {
		t.Fatal("fresh directory not served three epochs after the start")
	}
}

// TestDialMasqueradeIPv6Prefix checks an IPv6 peer is chosen for by its
// /64, so rotating within it shows one node, while /64s spread.
func TestDialMasqueradeIPv6Prefix(t *testing.T) {
	m, err := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{"a:1", "b:1", "c:1"}, Seed: []byte("seed")})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range 64 {
		first := m.upstream(&net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("2001:db8:0:%x::1", i)), Port: 1})
		for j := range 16 {
			ip := net.ParseIP(fmt.Sprintf("2001:db8:0:%x:%x:%x:%x:%x", i, j*977, j*31, j, (j*7919)&0xffff))
			if u := m.upstream(&net.TCPAddr{IP: ip, Port: 1000 + j}); u != first {
				t.Fatalf("%s went to %s, not %s, from the same /64", ip, u, first)
			}
		}
		seen[first] = true
	}
	if len(seen) != 3 {
		t.Fatalf("64 /64s reached %d upstreams", len(seen))
	}
}

// TestStreamReplayBootWriteFails checks a high-water epoch the boot file
// couldn't record retires no bucket, so a restart with the clock put back
// still has it.
func TestStreamReplayBootWriteFails(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	good := clientOpening(t, p, clk.env(81))
	if probe(t, srv, good, false).c == nil {
		t.Fatal("not served")
	}
	srv.replay.bootFault = func() error { return errors.New("disk full") }
	clk.epochs(2)
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served with the high-water epoch unrecorded")
	}
	srv.Close()
	clk.epochs(-2)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if probe(t, srv, good, false).c != nil {
		t.Fatal("replay served after a failed boot write and the clock put back")
	}
}

// TestStreamReplayBootRetry checks a failing boot write is retried at most
// once per interval, splicing meanwhile, and serving resumes once it lands.
func TestStreamReplayBootRetry(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), env: clk.env(80)})
	r := srv.replay
	var tries atomic.Int32
	fail := atomic.Bool{}
	fail.Store(true)
	r.bootFault = func() error {
		tries.Add(1)
		if fail.Load() {
			return errors.New("EIO")
		}
		return nil
	}
	wall := time.Unix(1_000_000, 0)
	var mu sync.Mutex
	r.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return wall }
	clk.epochs(1)
	for i := range 3 {
		if servedAt(t, p, srv, &clk, byte(100+i)) {
			t.Fatal("served while the boot file is stale")
		}
	}
	// One write within the interval, tried again once the reserve is freed.
	if tries.Load() != 2 {
		t.Fatalf("%d boot writes within the interval, want 2", tries.Load())
	}
	fail.Store(false)
	mu.Lock()
	wall = wall.Add(streamBootRetry)
	mu.Unlock()
	if !servedAt(t, p, srv, &clk, 110) || tries.Load() != 3 {
		t.Fatalf("after the interval: %d writes", tries.Load())
	}
}

// TestStreamReplayDirSync checks a failed directory sync fails the boot
// write, so the server stays held.
func TestStreamReplayDirSync(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), env: clk.env(80)})
	defer func(f func(string) error) { streamSyncDir = f }(streamSyncDir)
	streamSyncDir = func(string) error { return errors.New("fsync") }
	clk.epochs(1)
	if servedAt(t, p, srv, &clk, 120) {
		t.Fatal("served though the directory sync failed")
	}
}

// TestStreamReplayAppendFails checks a failed append, whole or partway,
// poisons its epoch, durably: neither the opening it failed on nor one
// served before is served again, before or after a restart, while other
// epochs serve on.
func TestStreamReplayAppendFails(t *testing.T) {
	p := streamProg(t, nil)
	for _, part := range []int{0, 7} {
		var clk streamClock
		dir := t.TempDir()
		srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
		next := func(seed byte) []byte {
			e := clk.env(seed)
			e.WallStart += 600e9
			return clientOpening(t, p, e)
		}
		good1 := clientOpening(t, p, clk.env(81))
		if !servedOpening(t, srv, good1) {
			t.Fatalf("%d: not served", part)
		}
		srv.replay.appendFault = func(f *os.File, rec []byte) error {
			f.Write(rec[:part])
			return errors.New("ENOSPC")
		}
		good2 := clientOpening(t, p, clk.env(82))
		if servedOpening(t, srv, good2) {
			t.Fatalf("%d: served though its append failed", part)
		}
		srv.replay.appendFault = nil
		if servedOpening(t, srv, good2) || servedOpening(t, srv, clientOpening(t, p, clk.env(85))) || !servedOpening(t, srv, next(83)) {
			t.Fatalf("%d: poisoned epoch served, or the next refused", part)
		}
		srv.Close()
		srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
		for i, b := range [][]byte{good1, good2} {
			if servedOpening(t, srv, b) {
				t.Fatalf("%d: opening %d served after a restart", part, i+1)
			}
		}
		if !servedOpening(t, srv, next(84)) {
			t.Fatalf("%d: the next epoch held after a restart", part)
		}
		srv.Close()
	}
}

func servedOpening(t *testing.T, srv *StreamServer, b []byte) bool {
	t.Helper()
	return probe(t, srv, b, false).c != nil
}

// TestStreamReplayTornRecord checks a bucket holding a record whose
// checksum fails is rejected, though it is aligned, and the server holds.
func TestStreamReplayTornRecord(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served")
	}
	srv.Close()
	files, _ := filepath.Glob(filepath.Join(dir, streamBucketPrefix+"*"))
	f, err := os.OpenFile(files[0], os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(bytes.Repeat([]byte{0xa5}, streamRecord))
	f.Close()
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served with a torn record in a bucket")
	}
}

// TestSpliceRelayReset checks a reset on either side ends the splice
// though the other side stays idle, leaking no goroutine.
func TestSpliceRelayReset(t *testing.T) {
	for _, side := range []string{"prober", "node"} {
		before := runtime.NumGoroutine()
		a, b := tcpPair(t)
		u, n := tcpPair(t)
		done := make(chan error, 1)
		go func() { done <- spliceRelay(b, nil, u) }()
		time.Sleep(20 * time.Millisecond)
		victim, idle := a, n
		if side == "node" {
			victim, idle = n, a
		}
		victim.SetLinger(0)
		victim.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s reset: splice still running", side)
		}
		idle.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := idle.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s reset: the idle side wasn't closed: %v", side, err)
		}
		idle.Close()
		deadline := time.Now().Add(2 * time.Second)
		for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if g := runtime.NumGoroutine(); g > before {
			t.Fatalf("%s reset: %d goroutines, %d before", side, g, before)
		}
	}
}

// kill ends srv as a crash would: the lock goes with the process, but
// nothing else runs.
func kill(srv *StreamServer) {
	r := srv.replay
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeBuckets()
	r.lock.Close()
	r.lock, r.closed = nil, true
}

// TestStreamReplayPoisonUnrecorded checks a poison that can't be written
// during a hold, then a crash, leaves the next start held from the
// high-water epoch the boot file keeps, not from the clock: when a clock
// that ran ahead to H is corrected, serving still waits until past H+3.
func TestStreamReplayPoisonUnrecorded(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	start := func() *StreamServer {
		t.Helper()
		srv, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	clk.epochs(10) // H
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served at H")
	}
	kill(srv)
	srv = start() // held until H+3
	clk.epochs(1)
	srv.replay.appendFault = func(*os.File, []byte) error { return errors.New("ENOSPC") }
	srv.replay.bootFault = func() error { return errors.New("ENOSPC") }
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served during the hold")
	}
	kill(srv)
	clk.epochs(-11) // the clock corrected
	srv = start()
	defer srv.Close()
	clk.epochs(3)
	if servedAt(t, p, srv, &clk, 83) {
		t.Fatal("served three epochs after the corrected clock, before H+3")
	}
	clk.epochs(11) // H+4: past the hold from high-water H+1
	if !servedAt(t, p, srv, &clk, 84) {
		t.Fatal("not served past the hold")
	}
}

// TestStreamReplayPerEpochRaise checks a clean restart that raises
// replay_per_epoch holds, so an opening spliced for a full bucket isn't
// served when replayed into the room the raise makes.
func TestStreamReplayPerEpochRaise(t *testing.T) {
	p2 := streamProg(t, func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 2 })
	p4 := streamProg(t, func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 4 })
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p2, serverOpts{dir: dir, env: clk.env(80)})
	for i := range 2 {
		if !servedAt(t, p2, srv, &clk, byte(81+i)) {
			t.Fatalf("opening %d not served", i)
		}
	}
	x := clientOpening(t, p2, clk.env(83))
	if servedOpening(t, srv, x) {
		t.Fatal("served into a full bucket")
	}
	srv.Close()
	srv4, err := p4.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv4.Close()
	if servedOpening(t, srv4, x) {
		t.Fatal("opening spliced for a full bucket served after raising replay_per_epoch")
	}
}

// TestStreamReplayProbe checks a state directory that fails the write
// probe at start is untrusted, and holds, and that one the boot file can't
// be written to either, read-only, fails the start with no server.
func TestStreamReplayProbe(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)}).Close()
	defer func(f func(string) error) { streamProbeDir = f }(streamProbeDir)
	streamProbeDir = func(string) error { return errors.New("EROFS") }
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 90) {
		t.Fatal("served from a directory that failed the write probe")
	}
	streamProbeDir = probeDir
	if err := probeDir(dir); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "probe.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe left its file: %v", err)
	}
	srv.Close()

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // a mode doesn't make the directory read-only
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	ro, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err == nil || ro != nil {
		t.Fatalf("read-only state directory: server %v, error %v", ro, err)
	}
}

// TestStreamReplayEpochChange checks state written under another epoch_s,
// or another key, is untrusted: the server holds three epochs in the new
// units, then serves, both ways.
func TestStreamReplayEpochChange(t *testing.T) {
	p600 := streamProg(t, nil)
	p3600 := streamProg(t, func(s *Spec) { s.Stream.Classify.EpochS = 3600 })
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p600, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p600, srv, &clk, 81) {
		t.Fatal("not served")
	}
	srv.Close()
	var logged []string
	start := func(p *Program, env Env) *StreamServer {
		t.Helper()
		srv, err := p.NewStreamServer(StreamServerConfig{Env: env, Masquerade: &spliceRec{}, StateDir: dir,
			BootID: func() (string, error) { return "boot-a", nil },
			Logf:   func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	for i, step := range []struct {
		p      *Program
		epochS int64
	}{{p3600, 3600}, {p600, 600}} {
		logged = nil
		srv := start(step.p, clk.env(80))
		if servedAt(t, step.p, srv, &clk, byte(90+i)) {
			t.Fatalf("epoch_s now %d: served at once", step.epochS)
		}
		if len(logged) != 1 || !strings.Contains(logged[0], "another epoch_s or key") {
			t.Fatalf("epoch_s now %d: logged %q", step.epochS, logged)
		}
		clk.off.Add(3 * step.epochS * 1e9)
		if !servedAt(t, step.p, srv, &clk, byte(95+i)) {
			t.Fatalf("epoch_s now %d: not served three of its epochs on", step.epochS)
		}
		srv.Close()
	}
	// Another key.
	env := clk.env(80)
	env.Key = bytes.Repeat([]byte{9}, 32)
	srv = start(p600, env)
	defer srv.Close()
	ce := clk.env(99)
	ce.Key = env.Key
	if probe(t, srv, clientOpening(t, p600, ce), false).c != nil {
		t.Fatal("served at once under another key")
	}
}

// TestStreamReplayUncleanRun checks a run whose state writes all failed,
// so Close couldn't record a clean shutdown, leaves the next start held,
// and that a clean Close doesn't.
func TestStreamReplayUncleanRun(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served")
	}
	srv.Close()
	// A clean Close: the restart serves at once.
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 82) {
		t.Fatal("held after a clean Close")
	}
	// Now every write fails: the directory went read-only.
	fail := func() error { return errors.New("EROFS") }
	srv.replay.appendFault = func(*os.File, []byte) error { return fail() }
	srv.replay.bootFault = fail
	x := clientOpening(t, p, clk.env(83))
	if servedOpening(t, srv, x) {
		t.Fatal("served though its append failed")
	}
	srv.Close()
	srv2, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	if servedOpening(t, srv2, x) {
		t.Fatal("replay served after an unclean run")
	}
}

// TestStreamReplayKilled checks a run that never reached Close, as after a
// crash or kill, leaves the next start held.
func TestStreamReplayKilled(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served")
	}
	kill(srv)
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served after a run that was killed")
	}
}

// TestStreamReplayCloseAfterFailures checks Close records no clean
// shutdown once a state write failed in the run, though the directory
// takes writes again by then.
func TestStreamReplayCloseAfterFailures(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	fail := func() error { return errors.New("EIO") }
	srv.replay.bootFault = fail
	clk.epochs(1)
	if servedAt(t, p, srv, &clk, 81) {
		t.Fatal("served with the boot file behind")
	}
	srv.replay.bootFault = nil
	srv.Close()
	srv2, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	if servedAt(t, p, srv2, &clk, 82) {
		t.Fatal("served after a run with a failed state write")
	}
}

// TestStreamReplayRollbackPastHigh checks an unclean start holds from the
// latest epoch a surviving bucket names when the boot file's high-water
// epoch is behind it, or the boot file is gone or corrupt: the clock ran
// on, the boot write failed, an append didn't, and the restart came with
// the clock back. A bucket under another state ID doesn't count.
func TestStreamReplayRollbackPastHigh(t *testing.T) {
	p := streamProg(t, nil)
	for _, boot := range []string{"kept", "deleted", "corrupt"} {
		var clk streamClock
		dir := t.TempDir()
		srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)}) // high-water E
		clk.epochs(10)
		srv.replay.bootFault = func() error { return errors.New("ENOSPC") }
		ahead := clk.env(81)
		ahead.WallStart += 600e9
		x := clientOpening(t, p, ahead) // tagged E+11, recorded, not served
		if servedOpening(t, srv, x) {
			t.Fatalf("%s: served with the boot file behind", boot)
		}
		kill(srv)
		switch path := filepath.Join(dir, streamBootFile); boot {
		case "deleted":
			os.Remove(path)
		case "corrupt":
			os.WriteFile(path, []byte("garbage"), 0o600)
		}
		clk.epochs(-10)
		srv2, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
		if err != nil {
			t.Fatal(err)
		}
		clk.epochs(10)
		if servedOpening(t, srv2, x) {
			t.Fatalf("%s: replay served after a rollback past the stored high-water epoch", boot)
		}
		clk.epochs(4) // E+14: past the hold from E+11
		if !servedAt(t, p, srv2, &clk, 82) {
			t.Fatalf("%s: not served past the hold", boot)
		}
		srv2.Close()
	}
	// A bucket from another state ID, far ahead, is ignored.
	var clk streamClock
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s0123456789abcdef0123456789abcdef-%d", streamBucketPrefix, streamWall/600e9+1000)), []byte(streamBucketMagic+"0123456789abcdef0123456789abcdef 4 boot-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	clk.epochs(3)
	if !servedAt(t, p, srv, &clk, 83) {
		t.Fatal("held by a bucket under another state ID")
	}
}

// TestStreamReplayInterruptedUnitsChange checks a start that finds the boot
// file in its units, but a bucket an interrupted start left from other
// units, counts that bucket's epoch for nothing: a start under epoch_s 3600
// rewrote the boot file, then died before it removed the 600 s buckets,
// whose epochs read six times too far ahead in 3600 s epochs.
func TestStreamReplayInterruptedUnitsChange(t *testing.T) {
	p600 := streamProg(t, nil)
	p3600 := streamProg(t, func(s *Spec) { s.Stream.Classify.EpochS = 3600 })
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p600, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p600, srv, &clk, 81) {
		t.Fatal("not served")
	}
	srv.Close()
	env := clk.env(80)
	e := (env.WallStart + env.Clock()) / 1e9 / 3600
	writeTestBoot(t, dir, "boot-a", testUnitsID(t, p3600, env.Key), p3600.stream.classify.ReplayPerEpoch, e+3, e, streamRunning)
	srv, err := p3600.NewStreamServer(StreamServerConfig{Env: env, Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if servedAt(t, p3600, srv, &clk, 82) {
		t.Fatal("served during the hold")
	}
	clk.off.Add(3 * 3600e9)
	if !servedAt(t, p3600, srv, &clk, 83) {
		t.Fatal("held by a bucket in the old units")
	}
}

// TestStreamReplayCapacityChangeKeepsHigh checks a change of
// replay_per_epoch alone keeps the high-water epoch: served at E+10,
// closed cleanly at E+11, the clock rolled back to E and the size raised,
// the restart doesn't serve the opening from E+10 again when the clock
// gets there, and holds until E+14, three past the stored high-water
// epoch, not E+13, three past the latest bucket.
func TestStreamReplayCapacityChangeKeepsHigh(t *testing.T) {
	p := streamProg(t, func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 2 })
	pBig := streamProg(t, func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 4 })
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)}) // E
	clk.epochs(10)
	x := clientOpening(t, p, clk.env(81))
	if !servedOpening(t, srv, x) {
		t.Fatal("not served at E+10")
	}
	clk.epochs(1)
	late := clk.env(82)
	late.WallStart -= 600e9
	if !servedOpening(t, srv, clientOpening(t, p, late)) { // tagged E+10: high-water E+11
		t.Fatal("not served at E+11")
	}
	srv.Close()
	clk.epochs(-11)
	var logged []string
	srv, err := pBig.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir,
		BootID: func() (string, error) { return "boot-a", nil },
		Logf:   func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if len(logged) != 1 || !strings.Contains(logged[0], "another replay_per_epoch") {
		t.Fatalf("logged %q", logged)
	}
	clk.epochs(10)
	if servedOpening(t, srv, x) {
		t.Fatal("replay served after a rollback and a replay_per_epoch change")
	}
	clk.epochs(3)
	if servedAt(t, pBig, srv, &clk, 83) {
		t.Fatal("served at E+13, inside the hold from the stored high-water epoch")
	}
	clk.epochs(1)
	if !servedAt(t, pBig, srv, &clk, 84) {
		t.Fatal("not served past the hold")
	}
}

// TestStreamReplayDiskFull checks a full volume, on which the boot file
// can't be written until room is made, doesn't stop serving for good: the
// server gives up its reserve to write the boot file, retires the expired
// bucket, and puts the reserve back.
func TestStreamReplayDiskFull(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	reserve := filepath.Join(dir, streamBootReserve)
	if st, err := os.Stat(reserve); err != nil || st.Size() != streamReserveSize {
		t.Fatalf("no reserve at start: %v", err)
	}
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served")
	}
	old := srv.replay.bucketPath(srv.epoch())
	exists := func(path string) bool { _, err := os.Stat(path); return err == nil }
	// The volume is full: nothing is written while the reserve and the
	// expired bucket take the room.
	srv.replay.bootFault = func() error {
		if exists(reserve) {
			return errors.New("ENOSPC")
		}
		return nil
	}
	srv.replay.appendFault = func(f *os.File, rec []byte) error {
		if exists(old) {
			return errors.New("ENOSPC")
		}
		_, err := f.Write(rec)
		return err
	}
	clk.epochs(2)
	if !servedAt(t, p, srv, &clk, 82) {
		t.Fatal("not served on a full volume")
	}
	if exists(old) {
		t.Fatal("expired bucket not retired")
	}
	if st, err := os.Stat(reserve); err != nil || st.Size() != streamReserveSize {
		t.Fatalf("reserve not put back: %v", err)
	}
}

// TestStreamTagBindsEpochS checks a tag made under one epoch_s doesn't
// check out under another, though the epoch's number matches: epoch N at
// 601 s comes N seconds after epoch N at 600 s, after a reload that cleared
// the bucket, with no clock rollback.
func TestStreamTagBindsEpochS(t *testing.T) {
	p600 := streamProg(t, nil)
	p601 := streamProg(t, func(s *Spec) { s.Stream.Classify.EpochS = 601 })
	n := streamWall / 600e9
	x := clientOpening(t, p600, streamEnv(81, n*600e9))
	srv := newTestServer(t, p601, serverOpts{dir: t.TempDir(), env: streamEnv(50, n*601e9)})
	if servedOpening(t, srv, x) {
		t.Fatal("a tag made under epoch_s 600 checked out under 601")
	}
	if !servedOpening(t, srv, clientOpening(t, p601, streamEnv(82, n*601e9))) {
		t.Fatal("a tag made under epoch_s 601 didn't check out")
	}
}

// TestStreamReplayHeaderWriteFails checks a bucket whose header write
// failed, with the poison unrecorded too, still records the epoch the run
// reached: after a crash and a restart with the clock back at E, the
// opening from E+10 isn't served when the clock gets there. And a state
// directory that can't be listed, or holds a bucket file whose name
// doesn't parse, fails the start.
func TestStreamReplayHeaderWriteFails(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)}) // E
	clk.epochs(10)
	srv.replay.bootFault = func() error { return errors.New("ENOSPC") }
	srv.replay.headFault = func(f *os.File, head []byte) error {
		f.Write(head[:5])
		return errors.New("ENOSPC")
	}
	x := clientOpening(t, p, clk.env(81))
	if servedOpening(t, srv, x) {
		t.Fatal("served though the header write failed")
	}
	kill(srv)
	files, _ := filepath.Glob(filepath.Join(dir, streamBucketPrefix+"*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); !strings.HasSuffix(f, ".tmp") && !strings.HasPrefix(string(b), streamBucketMagic) {
			t.Fatalf("bucket %s without its header", f)
		}
	}
	clk.epochs(-10)
	start := func() (*StreamServer, error) {
		return p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "boot-a", nil }})
	}
	srv, err := start()
	if err != nil {
		t.Fatal(err)
	}
	clk.epochs(10)
	if servedOpening(t, srv, x) {
		t.Fatal("served at E+10 after a header write and its poison failed")
	}
	srv.Close()

	defer func(f func(string) ([]os.DirEntry, error)) { streamReadDir = f }(streamReadDir)
	streamReadDir = func(string) ([]os.DirEntry, error) { return nil, errors.New("EIO") }
	if _, err := start(); err == nil {
		t.Fatal("started with a directory it couldn't list")
	}
	streamReadDir = os.ReadDir
	if err := os.WriteFile(filepath.Join(dir, streamBucketPrefix+"123"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(); err == nil {
		t.Fatal("started with a bucket file whose epoch it can't read")
	}
}

// TestStreamReplayAppendUsesReserve checks an append that fails on a full
// volume gives up the reserve and is tried again rather than poison its
// epoch, and the reserve goes back only after an append lands: with the
// volume full while the reserve is in place, every opening is still served.
func TestStreamReplayAppendUsesReserve(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	reserve := filepath.Join(dir, streamAppendReserve)
	full := func() bool { _, err := os.Stat(reserve); return err == nil }
	var fails atomic.Int32
	srv.replay.appendFault = func(f *os.File, rec []byte) error {
		if full() {
			fails.Add(1)
			f.Write(rec[:7])
			return errors.New("ENOSPC")
		}
		_, err := f.Write(rec)
		return err
	}
	for i := range 3 {
		if !servedAt(t, p, srv, &clk, byte(81+i)) {
			t.Fatalf("opening %d not served on a full volume", i)
		}
		if !full() {
			t.Fatalf("opening %d: reserve not put back after the append", i)
		}
	}
	if fails.Load() != 3 {
		t.Fatalf("%d failed appends, want 3", fails.Load())
	}
	srv.Close()
	srv = newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	if !servedAt(t, p, srv, &clk, 90) {
		t.Fatal("held after a run whose appends were retried: a torn record was left")
	}
}

// TestStreamReplayFullVolume checks a volume filled by the server's own
// buckets and an outside hog: appends spend the append reserve, then fail
// and poison their epoch, but the poison's boot write still lands in the
// boot reserve's room, which no append can take; the next epoch's boot
// write retires the buckets, serving resumes, and a restart serves.
func TestStreamReplayFullVolume(t *testing.T) {
	defer func(n int64, f func(string, int64) error) { streamReserveSize, streamSpace = n, f }(streamReserveSize, streamSpace)
	streamReserveSize = 512
	dir := t.TempDir()
	seedStateDir(t, dir, "b", "u", 1000, 100)
	var capacity atomic.Int64
	capacity.Store(1 << 40)
	used := func() int64 {
		ents, _ := os.ReadDir(dir)
		var n int64
		for _, e := range ents {
			if fi, err := e.Info(); err == nil {
				n += fi.Size()
			}
		}
		return n
	}
	streamSpace = func(_ string, n int64) error {
		if used()+n > capacity.Load() {
			return errors.New("ENOSPC")
		}
		return nil
	}
	open := func(now int64) *streamReplay {
		t.Helper()
		r, err := openStreamReplay(dir, "b", nil, 1000, now, "u", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.retry = 0
		return r
	}
	k := func(i int) streamReplayKey {
		var x streamReplayKey
		binary.BigEndian.PutUint32(x[:], uint32(i))
		return x
	}
	r := open(100)
	i := 0
	for ; i < 10; i++ {
		if !r.admit(k(i), 100, 100) {
			t.Fatalf("opening %d not served", i)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "hog"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	capacity.Store(used())
	for ; !r.poisoned[100]; i++ {
		if i > 1000 {
			t.Fatal("appends never failed on the full volume")
		}
		r.admit(k(i), 100, 100)
	}
	if r.dirty {
		t.Fatal("the poison wasn't recorded: an append took the boot write's room")
	}
	if !r.admit(k(i), 102, 102) {
		t.Fatal("serving didn't resume on the full volume")
	}
	if _, err := os.Stat(r.bucketPath(100)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the poisoned bucket didn't retire: %v", err)
	}
	r.close()
	r = open(102)
	defer r.close()
	if !r.admit(k(i+1), 102, 102) {
		t.Fatal("a restart on the full volume didn't serve")
	}
}

// TestStreamReplayFullVolumeRestart checks a restart, or a Close, on a
// volume left full with only the append reserve: a boot write spent the
// boot reserve, and an outside writer took its room and the rest. With no append to run then, the boot write takes the
// append reserve's room, so the start succeeds and holds after a crash, or
// serves after a clean Close once the old buckets retire.
func TestStreamReplayFullVolumeRestart(t *testing.T) {
	defer func(n int64, f func(string, int64) error) { streamReserveSize, streamSpace = n, f }(streamReserveSize, streamSpace)
	streamReserveSize = 512
	for _, end := range []string{"crash", "close"} {
		dir := t.TempDir()
		seedStateDir(t, dir, "b", "u", 1000, 100)
		var capacity atomic.Int64
		capacity.Store(1 << 40)
		used := func() int64 {
			ents, _ := os.ReadDir(dir)
			var n int64
			for _, e := range ents {
				if fi, err := e.Info(); err == nil {
					n += fi.Size()
				}
			}
			return n
		}
		streamSpace = func(_ string, n int64) error {
			if used()+n > capacity.Load() {
				return errors.New("ENOSPC")
			}
			return nil
		}
		open := func(now int64) *streamReplay {
			t.Helper()
			r, err := openStreamReplay(dir, "b", nil, 1000, now, "u", nil)
			if err != nil {
				t.Fatalf("%s: start on a full volume: %v", end, err)
			}
			r.retry = 0
			return r
		}
		k := func(i int) streamReplayKey { return streamReplayKey{byte(i)} }
		r := open(100)
		if !r.admit(k(1), 100, 100) {
			t.Fatalf("%s: not served", end)
		}
		if !r.admit(k(2), 101, 101) {
			t.Fatalf("%s: not served across the rollover", end)
		}
		capacity.Store(used())
		// A boot write spent the boot reserve, and something outside took
		// its room before it could come back.
		r.mu.Lock()
		r.freeReserve(&r.bootRes)
		r.mu.Unlock()
		if r.bootRes.held || !r.appendRes.held {
			t.Fatalf("%s: boot reserve held %v, append reserve held %v", end, r.bootRes.held, r.appendRes.held)
		}
		if err := os.WriteFile(filepath.Join(dir, "hog"), make([]byte, capacity.Load()-used()), 0o600); err != nil {
			t.Fatal(err)
		}
		if end == "crash" {
			r.mu.Lock()
			r.closeBuckets()
			r.lock.Close()
			r.lock, r.closed = nil, true
			r.mu.Unlock()
		} else {
			r.close()
			if b, _ := os.ReadFile(filepath.Join(dir, streamBootFile)); !strings.Contains(string(b), streamClean) {
				t.Fatal("close: no clean shutdown recorded on the full volume")
			}
		}
		r = open(101)
		if end == "crash" {
			if r.admit(k(3), 101, 101) {
				t.Fatal("crash: served during the hold")
			}
			if !r.admit(k(4), 104, 104) {
				t.Fatal("crash: not served past the hold")
			}
		} else if !r.admit(k(3), 103, 103) {
			// The volume's only room is the boot reserve's, so serving
			// resumes once the old buckets retire.
			t.Fatal("close: not served once the old buckets retired")
		}
		r.close()
	}
}

// TestStreamReplayEmptyBootID checks an empty boot ID with no error counts
// as no boot ID: a restart after a clean Close still holds.
func TestStreamReplayEmptyBootID(t *testing.T) {
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	start := func() *StreamServer {
		t.Helper()
		srv, err := p.NewStreamServer(StreamServerConfig{Env: clk.env(80), Masquerade: &spliceRec{}, StateDir: dir, BootID: func() (string, error) { return "", nil }})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	srv := start()
	clk.epochs(3)
	if !servedAt(t, p, srv, &clk, 81) {
		t.Fatal("not served three epochs after the first start")
	}
	srv.Close()
	srv = start()
	defer srv.Close()
	if servedAt(t, p, srv, &clk, 82) {
		t.Fatal("served after a clean Close with an empty boot ID")
	}
}

// TestStreamReplayBucketDirSync checks a new bucket whose directory sync
// fails isn't used, at the same epoch, until a sync succeeds: the append
// reserve's retry syncs again, and if that fails too the epoch is
// poisoned and the opening spliced.
func TestStreamReplayBucketDirSync(t *testing.T) {
	p := streamProg(t, nil)
	defer func(f func(string) error) { streamSyncDir = f }(streamSyncDir)
	for _, failures := range []int32{1 << 20, 1} {
		var clk streamClock
		srv := newTestServer(t, p, serverOpts{dir: t.TempDir(), env: clk.env(80)})
		var calls atomic.Int32
		streamSyncDir = func(string) error {
			if calls.Add(1) <= failures {
				return errors.New("fsync")
			}
			return nil
		}
		served := servedAt(t, p, srv, &clk, 81)
		streamSyncDir = syncDir
		if failures > 1 && served {
			t.Fatal("served though the bucket's directory sync kept failing")
		}
		if failures == 1 && !served {
			t.Fatal("not served though the directory sync succeeded on the retry")
		}
		srv.Close()
	}
}

// fullVolume simulates a volume of the given capacity under dir for the
// replay cache's writes; blockReserve also fails every reserve's creation,
// as when something outside takes the room first.
type fullVolume struct {
	dir          string
	capacity     atomic.Int64
	blockReserve atomic.Bool
}

func newFullVolume(t *testing.T, dir string) *fullVolume {
	v := &fullVolume{dir: dir}
	v.capacity.Store(1 << 40)
	old, oldSize := streamSpace, streamReserveSize
	t.Cleanup(func() { streamSpace, streamReserveSize = old, oldSize })
	streamReserveSize = 512
	streamSpace = func(_ string, n int64) error {
		if (v.blockReserve.Load() && n == streamReserveSize) || v.used()+n > v.capacity.Load() {
			return errors.New("ENOSPC")
		}
		return nil
	}
	return v
}

func (v *fullVolume) used() int64 {
	ents, _ := os.ReadDir(v.dir)
	var n int64
	for _, e := range ents {
		if fi, err := e.Info(); err == nil {
			n += fi.Size()
		}
	}
	return n
}

func (v *fullVolume) fill() { v.capacity.Store(v.used()) }

// TestStreamReplayFullVolumeRollover checks epochs roll over, run after
// run, on a full volume with appends between: the boot reserve a rollover's
// boot write spends comes back before any append can take its room, so the
// poison a full bucket needs still lands, and at 102 the boot write lands,
// bucket 100 retires and serving goes on.
func TestStreamReplayFullVolumeRollover(t *testing.T) {
	dir := t.TempDir()
	seedStateDir(t, dir, "b", "u", 1000, 100)
	v := newFullVolume(t, dir)
	r, err := openStreamReplay(dir, "b", nil, 1000, 100, "u", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	k := func(i int) streamReplayKey {
		var x streamReplayKey
		binary.BigEndian.PutUint32(x[:], uint32(i))
		return x
	}
	i := 0
	for ; i < 10; i++ {
		if !r.admit(k(i), 100, 100) {
			t.Fatalf("opening %d not served", i)
		}
	}
	v.fill()
	served := 0
	for n := 0; n < 200 && !r.poisoned[101]; n, i = n+1, i+1 {
		if r.admit(k(i), 101, 101) {
			served++
		}
	}
	if served == 0 || !r.poisoned[101] {
		t.Fatalf("at 101 on the full volume: %d served, poisoned %v", served, r.poisoned[101])
	}
	if r.dirty {
		t.Fatal("the poison at 101 wasn't recorded: appends took the boot reserve's room")
	}
	if !r.admit(k(i), 102, 102) {
		t.Fatal("not served at 102")
	}
	if _, err := os.Stat(r.bucketPath(100)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bucket 100 didn't retire at 102: %v", err)
	}
}

// TestStreamReplayNoAppendWithoutBootReserve checks an append doesn't run
// while the boot reserve is spent and can't come back: the opening is
// spliced and its epoch poisoned, no bucket takes the room, and the
// poison's boot write lands in it.
func TestStreamReplayNoAppendWithoutBootReserve(t *testing.T) {
	dir := t.TempDir()
	seedStateDir(t, dir, "b", "u", 1000, 100)
	v := newFullVolume(t, dir)
	r, err := openStreamReplay(dir, "b", nil, 1000, 100, "u", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if !r.admit(streamReplayKey{1}, 100, 100) {
		t.Fatal("not served")
	}
	v.fill()
	v.blockReserve.Store(true)
	if r.admit(streamReplayKey{2}, 101, 101) {
		t.Fatal("served with the boot reserve spent and no room to put it back")
	}
	if r.bootRes.held {
		t.Fatal("boot reserve held")
	}
	if _, err := os.Stat(r.bucketPath(101)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an append took the boot reserve's room: %v", err)
	}
	if !r.poisoned[101] || r.dirty {
		t.Fatalf("poisoned %v, boot file behind %v", r.poisoned[101], r.dirty)
	}
}

// TestStreamReplayLayoutReload checks a reload to a layout whose tag covers
// the same bytes, r_c[64] split into r_c[32] and pad[32], keeps the replay
// identity: an opening served before the reload is spliced after it.
func TestStreamReplayLayoutReload(t *testing.T) {
	split := strings.NewReplacer(
		`{"name": "r_c", "bytes": 64, "kind": "random"},`, `{"name": "r_c", "bytes": 32, "kind": "random"}, {"name": "pad", "bytes": 32, "kind": "random"},`,
		`"over": ["r_c", "epoch"]`, `"over": ["r_c", "pad", "epoch"]`,
		`{"uniform": [0, 4063]}`, `{"uniform": [0, 4031]}`, // pad counts as garbage
	).Replace(bip324Spec)
	s, err := Parse([]byte(split))
	if err != nil {
		t.Fatal(err)
	}
	pSplit, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := streamProg(t, nil)
	var clk streamClock
	dir := t.TempDir()
	srv := newTestServer(t, p, serverOpts{dir: dir, env: clk.env(80)})
	x := clientOpening(t, p, clk.env(81))
	if !servedOpening(t, srv, x) {
		t.Fatal("not served")
	}
	srv.Close()
	srv = newTestServer(t, pSplit, serverOpts{dir: dir, env: clk.env(80)})
	if servedOpening(t, srv, x) {
		t.Fatal("replay served after a reload to an equivalent layout")
	}
	if !servedOpening(t, srv, clientOpening(t, pSplit, clk.env(82))) {
		t.Fatal("a fresh opening under the split layout not served")
	}
}

// TestSpliceRelayUpstreamWritesFirst checks the prefix can't deadlock the
// relay over an unbuffered upstream that writes before it reads: the
// reverse copy is already running when the prefix goes.
func TestSpliceRelayUpstreamWritesFirst(t *testing.T) {
	client, conn := net.Pipe()
	up, node := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- spliceRelay(conn, []byte("prefix"), up) }()
	go func() {
		node.Write([]byte("hello")) // before reading anything
		io.ReadFull(node, make([]byte, 6))
		node.Close()
	}()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "hello" {
		t.Fatalf("relay deadlocked on the prefix: %q %v", got, err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay still running")
	}
}

// failConn fails its Read with err.
type failConn struct {
	net.Conn
	err error
}

func (c failConn) Read([]byte) (int, error) { return 0, c.err }

// slowCloseConn's Read waits for Close, then fails as a closed TCP
// connection does; Close lingers, so the other direction's error from it
// reaches the relay first.
type slowCloseConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *slowCloseConn) Read([]byte) (int, error)    { <-c.done; return 0, net.ErrClosed }
func (c *slowCloseConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *slowCloseConn) Close() error {
	first := false
	c.once.Do(func() { close(c.done); first = true })
	if first {
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// TestSpliceRelayFirstError checks the relay returns the error a direction
// met first, though the error its close causes in the other direction
// arrives before it.
func TestSpliceRelayFirstError(t *testing.T) {
	a, _ := net.Pipe()
	b, _ := net.Pipe()
	reset := errors.New("connection reset")
	err := spliceRelay(failConn{a, reset}, nil, &slowCloseConn{Conn: b, done: make(chan struct{})})
	if !errors.Is(err, reset) {
		t.Fatalf("relay returned %v, want the reset", err)
	}
}

// deadlineConn fails SetReadDeadline from its failFrom-th call on.
type deadlineConn struct {
	net.Conn
	calls    atomic.Int32
	failFrom int32
}

var errDeadline = errors.New("set deadline failed")

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	if c.calls.Add(1) >= c.failFrom {
		return errDeadline
	}
	return c.Conn.SetReadDeadline(t)
}

// TestStreamServerDeadlineFails checks a read deadline that can't be set
// ends the opening's read with what it has and the error, rather than
// reading with no deadline: at the start, or after the first bytes.
func TestStreamServerDeadlineFails(t *testing.T) {
	p := streamProg(t, nil)
	srv := newTestServer(t, p, serverOpts{dir: t.TempDir()})
	for _, failFrom := range []int32{1, 2} {
		client, conn := net.Pipe()
		dc := &deadlineConn{Conn: conn, failFrom: failFrom}
		go client.Write(make([]byte, 10))
		type result struct {
			prefix []byte
			err    error
		}
		ch := make(chan result, 1)
		go func() { b, err := srv.readOpening(dc, time.Now()); ch <- result{b, err} }()
		select {
		case r := <-ch:
			want := 0
			if failFrom == 2 {
				want = 10
			}
			if !errors.Is(r.err, errDeadline) || len(r.prefix) != want {
				t.Fatalf("deadline fails from call %d: %d bytes, %v", failFrom, len(r.prefix), r.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("deadline fails from call %d: the read never ended", failFrom)
		}
		client.Close()
		conn.Close()
	}
	// Accept splices what it read.
	client, conn := net.Pipe()
	defer client.Close()
	go client.Write(make([]byte, 10))
	masq := &spliceRec{}
	srv2 := newTestServer(t, p, serverOpts{dir: t.TempDir(), masq: masq})
	if _, err := srv2.Accept(&deadlineConn{Conn: conn, failFrom: 2}); !errors.Is(err, ErrStreamSpliced) || masq.count() != 1 || len(masq.prefixes[0]) != 10 {
		t.Fatalf("Accept: %v, %d splices", err, masq.count())
	}
}

// TestStreamReplayRetireResetsThrottle checks a bucket retiring clears the
// boot reserve's retry throttle: the room it frees lets the reserve back
// at once, so the next opening is served rather than spliced until the
// interval ends.
func TestStreamReplayRetireResetsThrottle(t *testing.T) {
	dir := t.TempDir()
	seedStateDir(t, dir, "b", "u", 1000, 100)
	v := newFullVolume(t, dir)
	r, err := openStreamReplay(dir, "b", nil, 1000, 100, "u", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.retry = time.Hour
	for i := range 20 {
		if !r.admit(streamReplayKey{byte(i)}, 100, 100) {
			t.Fatalf("opening %d not served", i)
		}
	}
	v.fill()
	v.blockReserve.Store(true)
	if r.admit(streamReplayKey{100}, 101, 101) || r.bootRes.held || r.bootRes.try.IsZero() {
		t.Fatal("served, or the reserve's restore not throttled, with no room for it")
	}
	v.blockReserve.Store(false)
	if !r.admit(streamReplayKey{101}, 102, 102) {
		t.Fatal("not served at 102 though retiring bucket 100 made room for the reserve")
	}
	if !r.bootRes.held {
		t.Fatal("boot reserve not back")
	}
}
