package glamour

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tlsSpec(steps string) string {
	return `{"shaping":1,"rules":[{"on":{` + tlsOut + `},"do":[` + steps + `]}]}`
}

func TestTLSRulesCompile(t *testing.T) {
	p, err := CompileJSON([]byte(tlsSpec(`{"split":{"field":"records","pieces":3,"at":["tls.extensions.start","tls.sni.middle"]}},{"segment":{"pieces":{"uniform":[2,4]},"at":["tls.sni.start"],"delay_ms":{"uniform":[5,30]}}}`)), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Level() != levelTLS || !p.HasTLSRules() || p.Class() != ClientOnly {
		t.Fatalf("level %d class %v", p.Level(), p.Class())
	}
	if ex := p.Explain(); !strings.Contains(ex, "split the ClientHello into 3 records, cutting at tls.extensions.start and tls.sni.middle") ||
		!strings.Contains(ex, "segment the ClientHello into") {
		t.Errorf("explain:\n%s", ex)
	}
	for spec, want := range map[string]string{
		tlsSpec(`{"split":{"field":"crypto","pieces":2}}`):                                          "records on tls.client_hello",
		tlsSpec(`{"split":{"field":"records","pieces":1}}`):                                         "2–8",
		tlsSpec(`{"split":{"field":"records","pieces":9}}`):                                         "2–8",
		tlsSpec(`{"split":{"field":"records"}}`):                                                    "missing",
		tlsSpec(`{"split":{"field":"records","pieces":2,"at":["tls.sni.end"]}}`):                    "not \"tls.sni.end\"",
		tlsSpec(`{"split":{"field":"records","pieces":3,"at":["tls.sni.start","tls.sni.start"]}}`):  "twice",
		tlsSpec(`{"split":{"field":"records","pieces":2,"at":["tls.sni.start","tls.sni.middle"]}}`): "a piece past each at position",
		tlsSpec(`{"segment":{"pieces":17}}`):                                                        "2–16",
		tlsSpec(`{"segment":{"pieces":2,"delay_ms":201}}`):                                          "0–200",
		tlsSpec(`{"segment":{"pieces":16,"delay_ms":20}}`):                                          "over the 200 ms cap",
		tlsSpec(`{"segment":{"pieces":16,"delay_ms":20}},{"segment":{"pieces":2}}`):                 "a second segment",
		tlsSpec(`{"split":{"field":"records","pieces":2}},{"choose":[{"weight":1,"do":[{"split":{"field":"records","pieces":3}}]},{"weight":1,"do":[]}]}`):                                                  "a second split",
		tlsSpec(`{"choose":[{"weight":1,"do":[{"split":{"field":"records","pieces":2}},{"segment":{"pieces":2}}]},{"weight":1,"do":[{"split":{"field":"records","pieces":3}},{"segment":{"pieces":4}}]}]}`): "",
		tlsSpec(`{"pad":{"trail":4}}`):                                                                         "tls.client_hello takes split",
		tlsSpec(`{"inject":{"size":30,"content":{"random":{}}}}`):                                              "tls.client_hello takes split",
		`{"shaping":1,"rules":[{"on":{"unit":"tls.client_hello","dir":"out","where":{"nth":[1,1]}},"do":[]}]}`: "dir and p only",
		`{"shaping":1,"rules":[{"on":{` + iniOut + `},"do":[{"segment":{"pieces":2}}]}]}`:                      "segment acts on tls.client_hello",
	} {
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if want == "" { // one of each per sibling branch compiles
			if err != nil {
				t.Errorf("%s: %v", spec, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", spec, err, want)
		}
	}
}

// recorder keeps each write a TLS stack (through WrapStream) makes.
type recorder struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (r *recorder) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.writes = append(r.writes, append([]byte(nil), b...))
	r.mu.Unlock()
	return r.Conn.Write(b)
}

// handshake dials an HTTPS test server for name through spec's WrapStream
// and fetches a page, returning the writes up to and including the
// ClientHello's.
func handshake(t *testing.T, spec, name string) [][]byte {
	t.Helper()
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.StartTLS()
	defer srv.Close()
	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{Conn: raw}
	seed := [32]byte{1}
	wc, err := p.WrapStream(rec, Env{Seed: &seed})
	if err != nil {
		t.Fatal(err)
	}
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.ServerName = name
	cfg.InsecureSkipVerify = true // the test certificate is example.com's; the name under test varies
	c := tls.Client(wc, cfg)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatalf("handshake through %s: %v", spec, err)
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(c)
	if !bytes.HasSuffix(body, []byte("ok")) {
		t.Fatalf("response %q", body)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return helloWrites(t, rec.writes)
}

// helloWrites is the writes that carry the ClientHello: those up to the end
// of its handshake message, whatever records it's in.
func helloWrites(t *testing.T, writes [][]byte) [][]byte {
	t.Helper()
	var flight []byte
	for i, w := range writes {
		flight = append(flight, w...)
		var msg []byte
		b := flight
		for len(b) >= 5 && len(b) >= 5+int(binary.BigEndian.Uint16(b[3:])) {
			n := int(binary.BigEndian.Uint16(b[3:]))
			msg = append(msg, b[5:5+n]...)
			b = b[5+n:]
			if len(msg) >= 4 && len(msg) >= 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
				if len(b) != 0 {
					t.Fatalf("a write carries the ClientHello's end and more")
				}
				return writes[:i+1]
			}
		}
	}
	t.Fatal("no whole ClientHello in the writes")
	return nil
}

// records parses TLS records out of a byte stream.
func records(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) >= 5 {
		n := int(binary.BigEndian.Uint16(b[3:]))
		if len(b) < 5+n {
			t.Fatalf("a short record")
		}
		out = append(out, b[5:5+n])
		b = b[5+n:]
	}
	return out
}

const sniName = "shaping.glamour.example"

func TestTLSStreamSplit(t *testing.T) {
	for _, at := range []string{`"tls.sni.middle"`, `"tls.sni.start"`, `"tls.extensions.start"`, ``} {
		w := handshake(t, tlsSpec(`{"split":{"field":"records","pieces":3,"at":[`+at+`]}}`), sniName)
		flight := bytes.Join(w, nil)
		recs := records(t, flight)
		if len(recs) != 3 {
			t.Fatalf("%s: %d records", at, len(recs))
		}
		msg := bytes.Join(recs, nil)
		pos := helloPositions(msg)
		switch at {
		case `"tls.sni.middle"`:
			for _, r := range recs {
				if bytes.Contains(r, []byte(sniName)) {
					t.Errorf("a record holds the whole SNI")
				}
			}
		case `"tls.sni.start"`:
			if !hasBoundary(recs, pos[posSNIStart]) {
				t.Errorf("no record starts at the SNI extension")
			}
		case `"tls.extensions.start"`:
			if !hasBoundary(recs, pos[posExtStart]) {
				t.Errorf("no record starts at the extensions' length")
			}
		}
	}
}

// hasBoundary reports whether a record starts at message offset m.
func hasBoundary(recs [][]byte, m int) bool {
	off := 0
	for _, r := range recs {
		if off == m {
			return true
		}
		off += len(r)
	}
	return false
}

func TestTLSStreamSegment(t *testing.T) {
	start := time.Now()
	w := handshake(t, tlsSpec(`{"split":{"field":"records","pieces":2,"at":["tls.extensions.start"]}},{"segment":{"pieces":4,"at":["tls.sni.middle"],"delay_ms":40}}`), sniName)
	if len(w) != 4 {
		t.Fatalf("%d writes", len(w))
	}
	if el := time.Since(start); el < 120*time.Millisecond {
		t.Errorf("3 gaps of 40 ms took %v", el)
	}
	for _, b := range w {
		if bytes.Contains(b, []byte(sniName)) {
			t.Errorf("a write holds the whole SNI")
		}
	}
	if recs := records(t, bytes.Join(w, nil)); len(recs) != 2 {
		t.Errorf("%d records", len(recs))
	}
	// A write cut where a record starts begins with that record's header.
	w = handshake(t, tlsSpec(`{"split":{"field":"records","pieces":2,"at":["tls.sni.start"]}},{"segment":{"pieces":2,"at":["tls.sni.start"]}}`), sniName)
	if len(w) != 2 || w[1][0] != 0x16 || len(records(t, w[1])) != 1 {
		t.Errorf("the second write doesn't start the second record: %x", w[1][:min(8, len(w[1]))])
	}
	// Segments alone keep the stack's own record.
	w = handshake(t, tlsSpec(`{"segment":{"pieces":3,"at":["tls.sni.middle"]}}`), sniName)
	if len(w) != 3 || len(records(t, bytes.Join(w, nil))) != 1 {
		t.Errorf("%d writes", len(w))
	}
}

// A rule that doesn't fire, and a tree that changes nothing, send the
// ClientHello as the stack wrote it.
func TestTLSStreamUnshaped(t *testing.T) {
	for _, spec := range []string{
		`{"shaping":1,"rules":[{"on":{` + tlsOut + `,"p":0},"do":[{"segment":{"pieces":4}}]}]}`,
		tlsSpec(`{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[]}]}`),
	} {
		if w := handshake(t, spec, sniName); len(w) != 1 || len(records(t, w[0])) != 1 {
			t.Errorf("%s: %d writes", spec, len(w))
		}
	}
}

// pipeConn records what's written, for the flight parser.
type pipeConn struct {
	net.Conn
	buf    bytes.Buffer
	n      int
	sizes  []int
	closed atomic.Bool
}

func (c *pipeConn) Close() error                     { c.closed.Store(true); return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

func (c *pipeConn) Write(b []byte) (int, error) {
	c.n++
	c.sizes = append(c.sizes, len(b))
	return c.buf.Write(b)
}

func wrapPipe(t *testing.T, spec string) (net.Conn, *pipeConn) {
	t.Helper()
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pc := &pipeConn{}
	seed := [32]byte{2}
	w, err := p.WrapStream(pc, Env{Seed: &seed})
	if err != nil {
		t.Fatal(err)
	}
	return w, pc
}

// helloBytes is a crypto/tls ClientHello record, captured.
func helloBytes(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: sniName, InsecureSkipVerify: true})
		c.Handshake()
	}()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatal(err)
	}
	rest := make([]byte, binary.BigEndian.Uint16(buf[3:]))
	if _, err := io.ReadFull(b, rest); err != nil {
		t.Fatal(err)
	}
	b.Close()
	return append(buf, rest...)
}

func TestTLSStreamFlights(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":2}}`)
	hello := helloBytes(t)
	// Written in pieces, it's held until whole, then split.
	w, pc := wrapPipe(t, spec)
	for _, chunk := range [][]byte{hello[:3], hello[3:40], hello[40:]} {
		if n, err := w.Write(chunk); err != nil || n != len(chunk) {
			t.Fatal(n, err)
		}
	}
	if recs := records(t, pc.buf.Bytes()); len(recs) != 2 || !bytes.Equal(bytes.Join(recs, nil), hello[5:]) {
		t.Fatalf("%d records", len(recs))
	}
	// Later bytes go through untouched.
	w.Write([]byte("later"))
	if !bytes.HasSuffix(pc.buf.Bytes(), []byte("later")) {
		t.Fatal("a later write was held or changed")
	}
	// A first flight that isn't a ClientHello goes out as written.
	for _, first := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), {0x17, 3, 3, 0, 2, 1, 2}, append([]byte{0x16, 3, 1, 0, 4}, 2, 0, 0, 0)} {
		w, pc := wrapPipe(t, spec)
		w.Write(first)
		if !bytes.Equal(pc.buf.Bytes(), first) {
			t.Errorf("%x: sent %x", first, pc.buf.Bytes())
		}
	}
	// Records after the ClientHello in the same write follow it untouched.
	ccs := []byte{0x14, 3, 3, 0, 1, 1}
	w, pc = wrapPipe(t, spec)
	if n, err := w.Write(append(append([]byte(nil), hello...), ccs...)); err != nil || n != len(hello)+len(ccs) {
		t.Fatal(n, err)
	}
	if out := pc.buf.Bytes(); !bytes.HasSuffix(out, ccs) || len(records(t, out[:len(out)-len(ccs)])) != 2 {
		t.Errorf("the trailing record didn't follow the shaped hello: %x", out[max(0, len(out)-12):])
	}
	// A record holding more than the ClientHello is left as written.
	more := append([]byte(nil), hello...)
	more = append(more, 0x14, 0, 0, 0)
	binary.BigEndian.PutUint16(more[3:], uint16(len(more)-5))
	w, pc = wrapPipe(t, spec)
	w.Write(more)
	if !bytes.Equal(pc.buf.Bytes(), more) {
		t.Errorf("a record with another message after the ClientHello was changed")
	}
	// A partial record whose handshake bytes already rule out a ClientHello
	// we shape goes out at once: another handshake type, or one declaring
	// more than 16 KiB.
	for _, part := range [][]byte{{0x16, 3, 1, 0, 100, 2}, {0x16, 3, 1, 0, 100, 1, 0, 0x50, 0},
		{0x16, 3, 1, 0, 2, 1, 0, 0x16, 3, 1, 0, 100, 0x50, 0}} { // the header across two records
		w, pc := wrapPipe(t, spec)
		if n, err := w.Write(part); err != nil || n != len(part) || !bytes.Equal(pc.buf.Bytes(), part) {
			t.Errorf("%x: held (%d, %v, sent %x)", part, n, err, pc.buf.Bytes())
		}
	}
	// One that could still be a ClientHello is held.
	w, pc = wrapPipe(t, spec)
	w.Write(hello[:12])
	if pc.buf.Len() != 0 {
		t.Error("a partial ClientHello went out early")
	}
	// A ClientHello past 16 KiB goes out as written.
	big := make([]byte, 0, 20000)
	big = append(big, 0x16, 3, 1, 0x40, 0x00, 1, 0, 0x4e, 0x20)
	big = append(big, make([]byte, 0x4000-4)...)
	w, pc = wrapPipe(t, spec)
	w.Write(big)
	if !bytes.Equal(pc.buf.Bytes(), big) {
		t.Errorf("an oversized ClientHello was held or changed")
	}
}

// The stack's ClientHello comes through whole: the records rejoin to it.
func TestHelloPositions(t *testing.T) {
	hello := helloBytes(t)
	m := hello[5:]
	pos := helloPositions(m)
	if pos[posExtStart] <= 4+2+32 || pos[posSNIStart] <= pos[posExtStart] || pos[posSNIMiddle] <= pos[posSNIStart] {
		t.Fatalf("positions %v", pos)
	}
	if got := string(m[pos[posSNIStart]+9 : pos[posSNIStart]+9+len(sniName)]); got != sniName {
		t.Fatalf("the SNI isn't where it was found: %q", got)
	}
	if !bytes.Contains(m[pos[posSNIMiddle]:], []byte(sniName[len(sniName)/2:])) {
		t.Fatal("the middle isn't inside the name")
	}
	// The extensions' length, found by hand: past the session ID, cipher
	// suites and compression methods.
	off := 4 + 2 + 32
	off += 1 + int(m[off])
	off += 2 + int(binary.BigEndian.Uint16(m[off:]))
	off += 1 + int(m[off])
	if pos[posExtStart] != off {
		t.Fatalf("the extensions start at %d, found %d", off, pos[posExtStart])
	}
	if p := helloPositions(m[:30]); p != [3]int{-1, -1, -1} {
		t.Fatalf("a short message: %v", p)
	}
}

// flakyConn fails its writes from the nth on, and turns Nagle off through
// Upstream().
type flakyConn struct {
	pipeConn
	failAt  int
	noDelay *noDelayConn
}

type noDelayConn struct{ set bool }

func (n *noDelayConn) SetNoDelay(b bool) error { n.set = b; return nil }

func (c *flakyConn) Upstream() any { return c.noDelay }

func (c *flakyConn) Write(b []byte) (int, error) {
	if c.n+1 >= c.failAt {
		c.n++
		return 0, io.ErrClosedPipe
	}
	return c.pipeConn.Write(b)
}

func (c *flakyConn) Close() error { c.closed.Store(true); return nil }

func wrapFlaky(t *testing.T, spec string, failAt int) (net.Conn, *flakyConn) {
	t.Helper()
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fc := &flakyConn{failAt: failAt, noDelay: &noDelayConn{}}
	seed := [32]byte{3}
	w, err := p.WrapStream(fc, Env{Seed: &seed})
	if err != nil {
		t.Fatal(err)
	}
	return w, fc
}

// A write error mid-ClientHello ends the stream: it closes the connection,
// and later writes fail rather than send a ClientHello's tail.
func TestTLSStreamWriteError(t *testing.T) {
	hello := helloBytes(t)
	w, fc := wrapFlaky(t, tlsSpec(`{"segment":{"pieces":4}}`), 3)
	w.Write(hello[:20])
	// Segmenting keeps the caller's bytes, so the count is those of the
	// write's that went out before the failure: all but the 20 held.
	if n, err := w.Write(hello[20:]); err == nil || n != fc.buf.Len()-20 || n == 0 {
		t.Fatalf("the failing write: %d of %d sent, %v", n, fc.buf.Len(), err)
	}
	if !fc.closed.Load() {
		t.Error("the connection is still open")
	}
	sent := fc.buf.Len()
	fc.failAt = 1 << 30 // the socket would take a retry now
	if _, err := w.Write(hello[20:]); err == nil || fc.buf.Len() != sent {
		t.Errorf("a retry: %v, %d more bytes", err, fc.buf.Len()-sent)
	}
	if !fc.noDelay.set {
		t.Error("Nagle is still on beneath an Upstream() wrapper")
	}
}

// A gap between writes ends at Close and at the write deadline, and a held
// write fails past the deadline.
func TestTLSStreamWaits(t *testing.T) {
	hello := helloBytes(t)
	spec := tlsSpec(`{"segment":{"pieces":2,"delay_ms":200}}`)
	w, _ := wrapPipe(t, spec)
	go func() { time.Sleep(20 * time.Millisecond); w.Close() }()
	start := time.Now()
	if _, err := w.Write(hello); !errors.Is(err, net.ErrClosed) || time.Since(start) > 150*time.Millisecond {
		t.Errorf("closed in the gap: %v after %v", err, time.Since(start))
	}
	w, _ = wrapPipe(t, spec)
	w.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	start = time.Now()
	if _, err := w.Write(hello); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 150*time.Millisecond {
		t.Errorf("a deadline in the gap: %v after %v", err, time.Since(start))
	}
	w, _ = wrapPipe(t, spec)
	w.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := w.Write(hello[:10]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("held past the deadline: %v", err)
	}
}

// A first byte that can't start a ClientHello goes out at once, and a
// ClientHello in two records is shaped however it's written.
func TestTLSStreamFlightBoundaries(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":3}}`)
	w, pc := wrapPipe(t, spec)
	w.Write([]byte("G"))
	if pc.buf.String() != "G" {
		t.Errorf("a one-byte greeting was held: %q", pc.buf.String())
	}
	hello := helloBytes(t)
	msg := hello[5:]
	two := append([]byte{0x16, 3, 1, 0, 50}, msg[:50]...)
	two = append(two, 0x16, 3, 1, byte((len(msg)-50)>>8), byte(len(msg)-50))
	two = append(two, msg[50:]...)
	for _, at := range []int{len(two), 55, 57, 60} {
		w, pc := wrapPipe(t, spec)
		w.Write(two[:at])
		w.Write(two[at:])
		recs := records(t, pc.buf.Bytes())
		if len(recs) != 3 || !bytes.Equal(bytes.Join(recs, nil), msg) {
			t.Errorf("written to %d then the rest: %d records", at, len(recs))
		}
	}
}

// The first rule that fires decides, and choose takes one branch.
func TestTLSStreamRuleChoice(t *testing.T) {
	hello := helloBytes(t)
	spec := `{"shaping":1,"rules":[{"on":{` + tlsOut + `,"p":0},"do":[{"segment":{"pieces":4}}]},
		{"on":{` + tlsOut + `},"do":[{"choose":[{"weight":1,"do":[{"split":{"field":"records","pieces":2}}]},{"weight":1,"do":[{"segment":{"pieces":3}}]}]}]}]}`
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range 40 {
		pc := &pipeConn{}
		seed := [32]byte{byte(i)}
		w, _ := p.WrapStream(pc, Env{Seed: &seed})
		w.Write(hello)
		recs := len(records(t, pc.buf.Bytes()))
		switch {
		case recs == 2 && pc.n == 1:
			seen["split"] = true
		case recs == 1 && pc.n == 3:
			seen["segment"] = true
		default:
			t.Fatalf("seed %d: %d records in %d writes", i, recs, pc.n)
		}
	}
	if !seen["split"] || !seen["segment"] {
		t.Errorf("branches taken: %v", seen)
	}
	// Two rules that both fire: only the first applies.
	w2, pc2 := wrapPipe(t, `{"shaping":1,"rules":[{"on":{`+tlsOut+`},"do":[{"split":{"field":"records","pieces":2}}]},{"on":{`+tlsOut+`},"do":[{"segment":{"pieces":3}}]}]}`)
	w2.Write(hello)
	if pc2.n != 1 || len(records(t, pc2.buf.Bytes())) != 2 {
		t.Errorf("the second rule applied too: %d writes", pc2.n)
	}
}

// The blocking bound follows each path's last segment.
func TestTLSBound(t *testing.T) {
	for steps, want := range map[string]int64{
		`{"split":{"field":"records","pieces":2}},{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"segment":{"pieces":5,"delay_ms":20}}]}]}`: 80,
		`{"choose":[{"weight":1,"do":[{"segment":{"pieces":3,"delay_ms":30}}]},{"weight":1,"do":[]}]}`:                                          60,
	} {
		p, err := CompileJSON([]byte(tlsSpec(steps)), CompileOptions{})
		if err != nil {
			t.Fatalf("%s: %v", steps, err)
		}
		if got := p.tlsRules[0].maxBlockMS; got != want {
			t.Errorf("%s: %d ms, want %d", steps, got, want)
		}
	}
}

// helloMsg builds a ClientHello message of exactly size bytes, its header
// included, with sni and a padding extension to fill it.
func helloMsg(t *testing.T, sni []byte, size int) []byte {
	t.Helper()
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0) // no session id, one suite, null compression
	var ext []byte
	if sni != nil { // nil: no server_name extension
		ext = append([]byte{0, 0, 0, 0}, sni...)
		binary.BigEndian.PutUint16(ext[2:], uint16(len(sni)))
	}
	pad := size - 4 - len(body) - 2 - len(ext) - 4
	ext = append(ext, 0, 21, byte(pad>>8), byte(pad))
	ext = append(ext, make([]byte, pad)...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	m := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	if len(m) != size {
		t.Fatalf("built %d bytes, not %d", len(m), size)
	}
	return m
}

// serverName is a server_name extension body with the given entries.
func serverName(entries ...[]byte) []byte {
	var list []byte
	for _, e := range entries {
		list = append(list, e...)
	}
	return append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
}

func nameEntry(typ byte, name string) []byte {
	return append([]byte{typ, byte(len(name) >> 8), byte(len(name))}, name...)
}

// The SNI middle is inside the host name entry, wherever it sits in the
// list, and absent when there's none.
func TestHelloPositionsEntries(t *testing.T) {
	const host = "host.example"
	m := helloMsg(t, serverName(nameEntry(7, "opaque-entry"), nameEntry(0, host)), 400)
	p := helloPositions(m)
	if p[posSNIMiddle] < 0 || !strings.HasPrefix(host[len(host)/2:], string(m[p[posSNIMiddle]:p[posSNIMiddle]+3])) {
		t.Errorf("the middle isn't in the host name: %d", p[posSNIMiddle])
	}
	m = helloMsg(t, serverName(nameEntry(7, "opaque-entry")), 400)
	if p := helloPositions(m); p[posSNIMiddle] != -1 || p[posSNIStart] < 0 {
		t.Errorf("no host name: %v", p)
	}
}

// A ClientHello of a full record, in two records, is split into records
// that each fit one; one byte more goes out as written.
func TestTLSStreamRecordCap(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":2}}`)
	for _, size := range []int{capTLSHello, capTLSHello + 1} {
		m := helloMsg(t, serverName(nameEntry(0, sniName)), size)
		in := append([]byte{0x16, 3, 1, 0x30, 0}, m[:0x3000]...)
		in = append(in, 0x16, 3, 1, byte((size-0x3000)>>8), byte(size-0x3000))
		in = append(in, m[0x3000:]...)
		for seed := range 20 {
			p, _ := CompileJSON([]byte(spec), CompileOptions{})
			pc := &pipeConn{}
			sd := [32]byte{byte(seed)}
			w, _ := p.WrapStream(pc, Env{Seed: &sd})
			n, err := w.Write(in)
			if err != nil || n != len(in) {
				t.Fatal(n, err)
			}
			if size > capTLSHello {
				// Its first record already declares too long a message.
				first, rest := in[:5+0x3000], in[5+0x3000:]
				pc := &pipeConn{}
				w, _ := p.WrapStream(pc, Env{Seed: &sd})
				w.Write(first)
				if !bytes.Equal(pc.buf.Bytes(), first) {
					t.Fatalf("%d bytes: the first record was held", size)
				}
				w.Write(rest)
				if !bytes.Equal(pc.buf.Bytes(), in) {
					t.Fatalf("%d bytes: changed", size)
				}
				continue
			}
			recs := records(t, pc.buf.Bytes())
			if len(recs) != 2 || !bytes.Equal(bytes.Join(recs, nil), m) || len(recs[0]) == 0x3000 {
				t.Fatalf("seed %d: %d records, the first %d bytes", seed, len(recs), len(recs[0]))
			}
			for _, r := range recs {
				if len(r) > 1<<14 {
					t.Fatalf("seed %d: a %d-byte record", seed, len(r))
				}
			}
		}
	}
}

// shortConn takes only part of a write, and refuses deadlines.
type shortConn struct {
	pipeConn
	take int
}

func (c *shortConn) Write(b []byte) (int, error) {
	n, _ := c.pipeConn.Write(b[:min(c.take, len(b))])
	return n, os.ErrDeadlineExceeded
}

func (c *shortConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

// A first flight sent as written reports how much of the caller's write
// went out; a deadline the socket refuses doesn't bind the gaps.
func TestTLSStreamPartialAndDeadline(t *testing.T) {
	p, _ := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2,"delay_ms":30}}`)), CompileOptions{})
	sc := &shortConn{take: 3}
	w, _ := p.WrapStream(sc, Env{})
	if n, err := w.Write([]byte("GET / HTTP/1.1")); n != 3 || err == nil {
		t.Errorf("a partial write: %d, %v", n, err)
	}
	pc := &refusingConn{}
	w, _ = p.WrapStream(pc, Env{})
	if err := w.SetWriteDeadline(time.Now().Add(time.Millisecond)); err == nil {
		t.Fatal("the refused deadline was taken")
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := w.Write(helloBytes(t)); err != nil {
		t.Errorf("a refused deadline bound the write: %v", err)
	}
}

type refusingConn struct{ pipeConn }

func (c *refusingConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

// A reframed hello's failed write counts none of the caller's bytes.
func TestTLSStreamWriteErrorReframed(t *testing.T) {
	hello := helloBytes(t)
	w, fc := wrapFlaky(t, tlsSpec(`{"split":{"field":"records","pieces":2}},{"segment":{"pieces":4}}`), 3)
	if n, err := w.Write(hello); err == nil || n != 0 || fc.buf.Len() == 0 {
		t.Fatalf("%d, %v, %d bytes out", n, err, fc.buf.Len())
	}
}

// The wrapper draws p, then the tree's choices and piece counts in tree
// order, then the cuts.
func TestTLSStreamDrawOrder(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":{"uniform":[2,8]}}},{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"segment":{"pieces":{"uniform":[2,16]}}}]}]}`)
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	hello := helloBytes(t)
	split, choose := p.tlsRules[0].do[0].tls.pieces, &p.tlsRules[0].do[1]
	for i := range 30 {
		sd := [32]byte{byte(i), 9}
		seed := binary.LittleEndian.Uint64(sd[8:])
		r := newPRNG(sd)
		wantRecs := int(split.sample(r, seed))
		branch := r.Uint64() % uint64(choose.wsum)
		wantWrites := 1
		if branch >= uint64(choose.weights[0]) {
			wantWrites = int(choose.branches[1][0].tls.pieces.sample(r, seed))
		}
		pc := &pipeConn{}
		w, _ := p.WrapStream(pc, Env{Seed: &sd})
		w.Write(hello)
		if recs := len(records(t, pc.buf.Bytes())); recs != wantRecs || pc.n != wantWrites {
			t.Fatalf("seed %d: %d records in %d writes, want %d in %d", i, recs, pc.n, wantRecs, wantWrites)
		}
	}
}

// snapConn keeps a stream's random state when the first write starts.
type snapConn struct {
	pipeConn
	s    *tlsStream
	snap []byte
}

func (c *snapConn) Write(b []byte) (int, error) {
	if c.snap == nil {
		c.snap, _ = c.s.r.c.MarshalBinary()
	}
	return c.pipeConn.Write(b)
}

// Every draw, gaps included, is made before the first write.
func TestTLSStreamDrawsBeforeWriting(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":{"uniform":[2,8]}}},{"segment":{"pieces":{"uniform":[2,6]},"delay_ms":{"uniform":[0,1]}}}`)
	p, _ := CompileJSON([]byte(spec), CompileOptions{})
	hello := helloBytes(t)
	msg := len(hello) - 5
	split, seg := p.tlsRules[0].do[0].tls, p.tlsRules[0].do[1].tls
	for i := range 10 {
		sd := [32]byte{byte(i), 7}
		seed := binary.LittleEndian.Uint64(sd[8:])
		r := newPRNG(sd)
		splitN, segN := int(split.pieces.sample(r, seed)), int(seg.pieces.sample(r, seed))
		recs := len(cuts(r, splitN, msg, nil)) + 1
		for range cuts(r, segN, msg+5*recs, nil) {
			seg.delay.sample(r, seed)
		}
		want, _ := r.c.MarshalBinary()
		sc := &snapConn{}
		w, _ := p.WrapStream(sc, Env{Seed: &sd})
		sc.s = asTLSStream(w)
		w.Write(hello)
		if !bytes.Equal(sc.snap, want) {
			t.Fatalf("seed %d: draws remained when the first write began", i)
		}
	}
}

// pausingConn records its deadlines, and pauses in the first setter call,
// after taking it, until released.
type pausingConn struct {
	pipeConn
	mu      sync.Mutex
	rd, wd  time.Time
	calls   int
	paused  chan struct{}
	release chan struct{}
}

func (c *pausingConn) pause() {
	c.mu.Lock()
	c.calls++
	first := c.calls == 1
	c.mu.Unlock()
	if first {
		close(c.paused)
		<-c.release
	}
}

func (c *pausingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.mu.Unlock()
	c.pause()
	return nil
}

func (c *pausingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	c.pause()
	return nil
}

// Two deadline setters at once leave the socket's read and write
// deadlines and the gate agreeing, under both wrappers, whichever setters
// they are.
func TestDeadlineSetters(t *testing.T) {
	p, _ := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2}}`)), CompileOptions{})
	for _, wrapper := range []string{"stream", "conn"} {
		for _, first := range []string{"SetDeadline", "SetWriteDeadline"} {
			pc := &pausingConn{paused: make(chan struct{}), release: make(chan struct{})}
			var w net.Conn
			var gate *writeGate
			if wrapper == "stream" {
				sw, _ := p.WrapStream(pc, Env{})
				w, gate = sw, &asTLSStream(sw).writeGate
			} else {
				cw, err := p.WrapConn(pc, Env{})
				if err != nil {
					t.Fatal(err)
				}
				w, gate = cw, &cw.writeGate
			}
			set := w.SetDeadline
			if first == "SetWriteDeadline" {
				set = w.SetWriteDeadline
				pc.rd = time.Time{}
			}
			short := time.Now().Add(time.Millisecond)
			done := make(chan struct{})
			go func() { set(short); close(done) }()
			<-pc.paused // the first setter has reached the socket
			second := make(chan struct{})
			go func() { w.SetDeadline(time.Time{}); close(second) }()
			// The second must wait its turn: it never reaches the socket
			// while the first is mid-way.
			early := false
			for end := time.Now().Add(100 * time.Millisecond); time.Now().Before(end) && !early; time.Sleep(time.Millisecond) {
				pc.mu.Lock()
				early = pc.calls > 1
				pc.mu.Unlock()
			}
			close(pc.release)
			<-done
			<-second
			if early {
				t.Errorf("%s, %s first: a second setter reached the socket while the first was paused", wrapper, first)
			}
			pc.mu.Lock()
			if !pc.rd.Equal(pc.wd) || !gate.writeDeadline().Equal(pc.wd) {
				t.Errorf("%s, %s first: read %v, write %v, gate %v", wrapper, first, pc.rd, pc.wd, gate.writeDeadline())
			}
			pc.mu.Unlock()
		}
	}
}

// halfConn takes half of its failing write, then reports the error.
type halfConn struct {
	pipeConn
	failAt int
}

func (c *halfConn) Write(b []byte) (int, error) {
	if c.n+1 >= c.failAt {
		n, _ := c.pipeConn.Write(b[:len(b)/2])
		return n, io.ErrClosedPipe
	}
	return c.pipeConn.Write(b)
}

// A failed write counts the caller's bytes that went out, including those
// the failing socket write took, less those an earlier Write held; for a
// reframed hello, those after it once it's all out.
func TestTLSStreamWriteCounts(t *testing.T) {
	hello := helloBytes(t)
	ccs := []byte{0x14, 3, 3, 0, 1, 1, 0x17, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	in := append(append([]byte(nil), hello...), ccs...)
	for _, c := range []struct {
		name, spec string
		failAt     int
		want       func(sent int) int
	}{
		{"unshaped", `{"shaping":1,"rules":[{"on":{` + tlsOut + `,"p":0},"do":[{"segment":{"pieces":2}}]}]}`, 1, func(sent int) int { return sent - 20 }},
		{"segmented", tlsSpec(`{"segment":{"pieces":3}}`), 3, func(sent int) int { return sent - 20 }},
		// One write, which fails halfway through the reframed hello:
		// none of the caller's bytes count.
		{"reframed", tlsSpec(`{"split":{"field":"records","pieces":2}}`), 1, func(int) int { return 0 }},
	} {
		p, _ := CompileJSON([]byte(c.spec), CompileOptions{})
		hc := &halfConn{failAt: c.failAt}
		w, _ := p.WrapStream(hc, Env{})
		w.Write(in[:20])
		n, err := w.Write(in[20:])
		if err == nil || n != c.want(hc.buf.Len()) {
			t.Errorf("%s: %d, %v; %d bytes out", c.name, n, err, hc.buf.Len())
		}
	}
}

// Once a reframed hello is all out, the trailing bytes after it count.
func TestTLSStreamReframedTrailingCount(t *testing.T) {
	hello := helloBytes(t)
	trail := []byte{0x17, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	in := append(append([]byte(nil), hello...), trail...)
	p, _ := CompileJSON([]byte(tlsSpec(`{"split":{"field":"records","pieces":2}}`)), CompileOptions{})
	sc := &shortConn{take: len(hello) + 5 + 6} // the hello, one more header, and 6 trailing bytes
	w, _ := p.WrapStream(sc, Env{})
	if n, err := w.Write(in); err == nil || n != len(hello)+6 {
		t.Errorf("%d, %v", n, err)
	}
	// With 20 bytes held from an earlier Write, this one counts the rest.
	sc = &shortConn{take: len(hello) + 5 + 6}
	w, _ = p.WrapStream(sc, Env{})
	w.Write(in[:20])
	if n, err := w.Write(in[20:]); err == nil || n != len(hello)+6-20 {
		t.Errorf("after a held prefix: %d, %v", n, err)
	}
}

// The level-9 vocabulary publishes the TLS caps.
func TestVocabTLSCaps(t *testing.T) {
	caps := node(t, vocabSchema(t, LevelMax), "x-glamour", "caps")
	for k, v := range map[string]int{"tls_records": capTLSRecords, "tls_writes": capTLSWrites, "tls_hello_bytes": capTLSHello} {
		if got, ok := caps[k].(float64); !ok || int(got) != v {
			t.Errorf("caps.%s = %v, want %d", k, caps[k], v)
		}
	}
}

// SetDeadline sets both deadlines and SetWriteDeadline only the write one,
// on the socket, with the gate following the write side, in both wrappers.
func TestDeadlineSides(t *testing.T) {
	p, _ := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2}}`)), CompileOptions{})
	for _, wrapper := range []string{"stream", "conn"} {
		pc := &pausingConn{paused: make(chan struct{}), release: make(chan struct{})}
		close(pc.release)
		var w net.Conn
		var gate *writeGate
		if wrapper == "stream" {
			sw, _ := p.WrapStream(pc, Env{})
			w, gate = sw, &asTLSStream(sw).writeGate
		} else {
			cw, _ := p.WrapConn(pc, Env{})
			w, gate = cw, &cw.writeGate
		}
		t1, t2 := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
		w.SetDeadline(t1)
		if !pc.rd.Equal(t1) || !pc.wd.Equal(t1) || !gate.writeDeadline().Equal(t1) {
			t.Errorf("%s, SetDeadline: read %v, write %v, gate %v", wrapper, pc.rd, pc.wd, gate.writeDeadline())
		}
		w.SetWriteDeadline(t2)
		if !pc.rd.Equal(t1) || !pc.wd.Equal(t2) || !gate.writeDeadline().Equal(t2) {
			t.Errorf("%s: read %v, write %v, gate %v", wrapper, pc.rd, pc.wd, gate.writeDeadline())
		}
	}
}

// A ClientHello with no SNI, as on a dial by IP, is still cut as asked,
// random cuts standing in for the SNI positions.
func TestTLSStreamNoSNI(t *testing.T) {
	m := helloMsg(t, nil, 300)
	if p := helloPositions(m); p[posSNIStart] != -1 || p[posSNIMiddle] != -1 || p[posExtStart] < 0 {
		t.Fatalf("positions %v", p)
	}
	in := append([]byte{0x16, 3, 1, byte(len(m) >> 8), byte(len(m))}, m...)
	w, pc := wrapPipe(t, tlsSpec(`{"split":{"field":"records","pieces":3,"at":["tls.sni.middle"]}},{"segment":{"pieces":3,"at":["tls.sni.start"]}}`))
	if n, err := w.Write(in); err != nil || n != len(in) {
		t.Fatal(n, err)
	}
	recs := records(t, pc.buf.Bytes())
	if len(recs) != 3 || pc.n != 3 || !bytes.Equal(bytes.Join(recs, nil), m) {
		t.Errorf("%d records in %d writes", len(recs), pc.n)
	}
	// The absent positions take no cut of their own: the same seed with no
	// at lists cuts the same.
	w2, pc2 := wrapPipe(t, tlsSpec(`{"split":{"field":"records","pieces":3}},{"segment":{"pieces":3}}`))
	w2.Write(in)
	if !bytes.Equal(pc.buf.Bytes(), pc2.buf.Bytes()) || !slices.Equal(pc.sizes, pc2.sizes) {
		t.Error("an absent SNI position changed the cuts")
	}
}

// halfCloser records writes and half-closes, in order, and can fail them.
type halfCloser struct {
	pipeConn
	log        []string
	failWrite  bool
	failHalfCl bool
}

func (c *halfCloser) Write(b []byte) (int, error) {
	c.log = append(c.log, fmt.Sprintf("write %d", len(b)))
	if c.failWrite {
		return 0, io.ErrClosedPipe
	}
	return c.pipeConn.Write(b)
}

func (c *halfCloser) CloseWrite() error {
	c.log = append(c.log, "closewrite")
	if c.failHalfCl {
		return errors.ErrUnsupported
	}
	return nil
}

// upstreamOnly wraps a conn, offering CloseWrite only through Upstream().
type upstreamOnly struct {
	net.Conn
	up any
}

func (u *upstreamOnly) Upstream() any { return u.up }

type closeWriter interface{ CloseWrite() error }

// The wrapper has CloseWrite exactly when the conn it wraps does, itself.
// CloseWrite sends a first flight still held, as written, then half-closes;
// a failed send ends the stream, and a failed half-close with nothing held
// leaves the first flight to be shaped. Close does no I/O.
func TestTLSStreamHalfClose(t *testing.T) {
	spec := tlsSpec(`{"split":{"field":"records","pieces":2}}`)
	p, _ := CompileJSON([]byte(spec), CompileOptions{})
	hello := helloBytes(t)
	prefix := hello[:12] // could still be a ClientHello: held

	hc := &halfCloser{}
	w, _ := p.WrapStream(hc, Env{})
	w.Write(prefix)
	if hc.buf.Len() != 0 {
		t.Fatal("the prefix wasn't held")
	}
	if err := w.(closeWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hc.buf.Bytes(), prefix) || !slices.Equal(hc.log, []string{"write 12", "closewrite"}) {
		t.Errorf("sent %x, in the order %v", hc.buf.Bytes(), hc.log)
	}

	for _, c := range []net.Conn{&pipeConn{}, &upstreamOnly{Conn: &pipeConn{}, up: &halfCloser{}}} {
		w, _ := p.WrapStream(c, Env{})
		if _, ok := w.(closeWriter); ok {
			t.Errorf("%T: CloseWrite offered", c)
		}
	}

	hc = &halfCloser{failWrite: true}
	w, _ = p.WrapStream(hc, Env{})
	w.Write(prefix)
	if err := w.(closeWriter).CloseWrite(); err == nil || !hc.closed.Load() || slices.Contains(hc.log, "closewrite") {
		t.Errorf("a failed send: %v, closed %v, %v", err, hc.closed.Load(), hc.log)
	}
	if _, err := w.Write(hello); err == nil {
		t.Error("a Write after a failed send")
	}

	hc = &halfCloser{failHalfCl: true}
	w, _ = p.WrapStream(hc, Env{})
	if err := w.(closeWriter).CloseWrite(); err == nil {
		t.Fatal("the half-close didn't fail")
	}
	w.Write(hello)
	if recs := records(t, hc.buf.Bytes()); len(recs) != 2 {
		t.Errorf("after a failed half-close the hello went out in %d records", len(recs))
	}

	w, pc := wrapPipe(t, spec)
	w.Write(prefix)
	w.Close()
	if pc.buf.Len() != 0 || !pc.closed.Load() {
		t.Errorf("Close sent %d bytes", pc.buf.Len())
	}
}

// Over TCP, the peer reads the held bytes, then EOF, and can still reply.
func TestTLSStreamHalfCloseTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(got)
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
		c.Write([]byte("reply"))
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	p, _ := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2}}`)), CompileOptions{})
	w, _ := p.WrapStream(raw, Env{})
	w.SetDeadline(time.Now().Add(5 * time.Second))
	prefix := helloBytes(t)[:12]
	w.Write(prefix)
	if err := w.(closeWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var b []byte
	select {
	case b = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer read nothing")
	}
	if !bytes.Equal(b, prefix) {
		t.Errorf("the peer read %x", b)
	}
	if reply, _ := io.ReadAll(w); string(reply) != "reply" {
		t.Errorf("reply %q", reply)
	}
}

// asTLSStream is the *tlsStream WrapStream returned, with or without
// CloseWrite.
func asTLSStream(c net.Conn) *tlsStream {
	if h, ok := c.(halfCloseStream); ok {
		return h.tlsStream
	}
	return c.(*tlsStream)
}

// blockingHalfCloser blocks writes past the first blockAfter (1 if zero)
// until released.
type blockingHalfCloser struct {
	halfCloser
	blockAfter int32
	writes     atomic.Int32
	release    chan struct{}
}

func (c *blockingHalfCloser) Write(b []byte) (int, error) {
	if c.writes.Add(1) > max(c.blockAfter, 1) {
		<-c.release
	}
	return len(b), nil
}

// Once the first flight is out, CloseWrite doesn't wait for a Write
// blocked on the socket. After a half-close, a Write fails with
// net.ErrClosed and a second CloseWrite does nothing, held bytes or not.
// Past the write deadline, CloseWrite keeps a held flight for a later
// try. A half-close that fails after sending held bytes ends the stream,
// and CloseWrite after Close reports net.ErrClosed.
func TestTLSStreamHalfCloseStates(t *testing.T) {
	p, _ := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2}}`)), CompileOptions{})
	hello := helloBytes(t)
	prefix := hello[:12]

	bc := &blockingHalfCloser{release: make(chan struct{})}
	w, _ := p.WrapStream(bc, Env{})
	w.Write(append([]byte("x"), hello...)) // not a ClientHello: out at once
	go w.Write([]byte("blocked"))
	for bc.writes.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 1)
	go func() { done <- w.(closeWriter).CloseWrite() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Error("CloseWrite waited for a blocked Write")
	}
	close(bc.release)

	// A Write that queued on the lock while the first flight went out, in
	// two writes with a gap, then blocks on the socket: CloseWrite doesn't
	// wait for it either.
	gp, err := CompileJSON([]byte(tlsSpec(`{"segment":{"pieces":2,"delay_ms":200}}`)), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bc = &blockingHalfCloser{blockAfter: 2, release: make(chan struct{})}
	w, _ = gp.WrapStream(bc, Env{})
	go w.Write(hello)
	for bc.writes.Load() < 1 {
		time.Sleep(time.Millisecond)
	}
	go w.Write([]byte("queued")) // waits on the lock through the gap
	for bc.writes.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	done = make(chan error, 1)
	go func() { done <- w.(closeWriter).CloseWrite() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Error("CloseWrite waited for a Write that queued during the first flight")
	}
	close(bc.release)

	for _, c := range []struct {
		name  string
		first []byte
	}{{"nothing written", nil}, {"a prefix held", prefix}, {"the first flight out", append([]byte("x"), hello...)}} {
		hc := &halfCloser{}
		w, _ := p.WrapStream(hc, Env{})
		w.Write(c.first)
		w.(closeWriter).CloseWrite()
		out := hc.buf.Len()
		if _, err := w.Write(hello); !errors.Is(err, net.ErrClosed) || hc.buf.Len() != out {
			t.Errorf("%s: a Write after the half-close: %v", c.name, err)
		}
		if err := w.(closeWriter).CloseWrite(); err != nil || slices.Index(hc.log, "closewrite") != len(hc.log)-1 {
			t.Errorf("%s: a second CloseWrite: %v, %v", c.name, err, hc.log)
		}
	}

	hc := &halfCloser{}
	w, _ = p.WrapStream(hc, Env{})
	w.Write(prefix)
	w.SetWriteDeadline(time.Now().Add(-time.Second))
	if err := w.(closeWriter).CloseWrite(); !errors.Is(err, os.ErrDeadlineExceeded) || len(hc.log) != 0 || hc.closed.Load() {
		t.Errorf("past the deadline: %v, %v, closed %v", err, hc.log, hc.closed.Load())
	}
	w.SetWriteDeadline(time.Time{})
	if err := w.(closeWriter).CloseWrite(); err != nil || !bytes.Equal(hc.buf.Bytes(), prefix) {
		t.Errorf("a retry: %v, sent %x", err, hc.buf.Bytes())
	}

	// A half-close that fails once the first flight is out leaves the
	// stream writable.
	hc = &halfCloser{failHalfCl: true}
	w, _ = p.WrapStream(hc, Env{})
	w.Write(append([]byte("x"), hello...))
	if err := w.(closeWriter).CloseWrite(); err == nil {
		t.Fatal("the half-close didn't fail")
	}
	if _, err := w.Write([]byte("more")); err != nil || hc.closed.Load() || !bytes.HasSuffix(hc.buf.Bytes(), []byte("more")) {
		t.Errorf("a Write after a failed half-close: %v, closed %v", err, hc.closed.Load())
	}

	hc = &halfCloser{failHalfCl: true}
	w, _ = p.WrapStream(hc, Env{})
	w.Write(prefix)
	if err := w.(closeWriter).CloseWrite(); err == nil || !hc.closed.Load() {
		t.Errorf("a failed half-close after a send: %v, closed %v", err, hc.closed.Load())
	}
	if _, err := w.Write(hello[12:]); err == nil {
		t.Error("a Write after the stream ended")
	}

	hc = &halfCloser{}
	w, _ = p.WrapStream(hc, Env{})
	w.Write(prefix)
	w.Close()
	if err := w.(closeWriter).CloseWrite(); !errors.Is(err, net.ErrClosed) || hc.buf.Len() != 0 {
		t.Errorf("after Close: %v, %d bytes out", err, hc.buf.Len())
	}
}
