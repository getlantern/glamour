package glamour

import (
	"bytes"
	"encoding/binary"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func seed(b byte) *[32]byte {
	var s [32]byte
	s[0] = b
	return &s
}

// fakeClock is a pinned monotonic clock.
type fakeClock struct{ t int64 }

func (c *fakeClock) now() int64       { return c.t }
func (c *fakeClock) advance(ns int64) { c.t += ns }

func mustBuiltin(t testing.TB, name string) *Program {
	t.Helper()
	p, err := Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func framingSpecs() []string {
	return []string{"salamander-compat", "gecko-compat", "utp-bt", "webrtc-dtls", "h3-tagged"}
}

// quicInitial builds a client Initial of length n that mayCarryClientHello
// accepts.
func quicInitial(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i * 7)
	}
	p[0] = 0xc3
	binary.BigEndian.PutUint32(p[1:], quicVersion1)
	p[5] = 8
	p[14] = 8
	p[23] = 0 // token length
	binary.BigEndian.PutUint16(p[24:], uint16(n-26)|0x4000)
	return p
}

func shortHeader(n int, b byte) []byte {
	p := bytes.Repeat([]byte{b}, n)
	p[0] = 0x40 | b&0x3f
	return p
}

func TestParseStrict(t *testing.T) {
	cases := map[string]string{
		"unknown field":      `{"shaping":1,"bogus":1}`,
		"duplicate key":      `{"shaping":1,"name":"a","name":"b"}`,
		"trailing data":      `{"shaping":1} {}`,
		"version 2":          `{"shaping":2}`,
		"missing version":    `{"name":"x"}`,
		"nested unknown":     `{"shaping":1,"prelude":[{"when":"flow_start","size":8,"content":{"random":{}},"extra":1}]}`,
		"case-folded key":    `{"Shaping":1}`,
		"case-folded nested": `{"shaping":1,"prelude":[{"When":"flow_start","size":8,"content":{"random":{}}}]}`,
		"bad dist":           `{"shaping":1,"prelude":[{"when":"flow_start","size":{"uniform":[1,2],"choice":[[1,1]]},"content":{"random":{}}}]}`,
	}
	for name, js := range cases {
		if _, err := Parse([]byte(js)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	big := `{"shaping":1,"name":"` + strings.Repeat("x", capSpecBytes) + `"}`
	if _, err := Parse([]byte(big)); err == nil {
		t.Error("oversized spec parsed")
	}
}

func TestHashIsCanonical(t *testing.T) {
	a := `{"shaping":1,"name":"j","prelude":[{"when":"flow_start","size":{"uniform":[8,64]},"content":{"random":{}}}]}`
	b := "{\n  \"prelude\": [ {\"content\": {\"random\": {}}, \"size\": {\"uniform\": [8, 64]}, \"when\": \"flow_start\"} ],\n  \"name\": \"j\", \"shaping\": 1\n}"
	pa, err := CompileJSON([]byte(a), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := CompileJSON([]byte(b), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pa.Hash() != pb.Hash() {
		t.Fatalf("hash differs for the same spec:\n%s\n%s", pa.CanonicalJSON(), pb.CanonicalJSON())
	}
	c := strings.Replace(a, "64", "65", 1)
	pc, _ := CompileJSON([]byte(c), CompileOptions{})
	if pc.Hash() == pa.Hash() {
		t.Fatal("different specs share a hash")
	}
}

func TestCompileRejects(t *testing.T) {
	hdr := func(fields string, extra string) string {
		return `{"shaping":1,"key":{"kdf":"hkdf-sha256"},"framing":{"stages":[{"header":[` + fields + `]` + extra + `}]}}`
	}
	cases := []struct{ name, spec, want string }{
		{"overhead over 32", hdr(`{"bytes":8,"kind":"random"},{"bytes":8,"kind":"random"},{"bytes":8,"kind":"random"},{"bytes":8,"kind":"random"},{"bytes":1,"kind":"random"}`, ""), "overhead"},
		{"bits don't pack", hdr(`{"bits":3,"kind":"random"}`, ""), "whole number of bytes"},
		{"misaligned byte field", hdr(`{"bits":4,"kind":"random"},{"bytes":1,"kind":"random"},{"bits":4,"kind":"random"}`, ""), "byte boundary"},
		{"const too wide", hdr(`{"bytes":1,"kind":"const","value":300}`, ""), "does not fit"},
		{"tag too short", hdr(`{"bytes":2,"kind":"tag"}`, ""), "tag must be"},
		{"periodic without while_active", `{"shaping":1,"prelude":[{"when":{"periodic_ms":2000},"content":{"stun_binding_request":{}}}]}`, "while_active_ms"},
		{"periodic too fast", `{"shaping":1,"prelude":[{"when":{"periodic_ms":100,"while_active_ms":1000},"content":{"stun_binding_request":{}}}]}`, "minimum"},
		{"too many per trigger", `{"shaping":1,"prelude":[{"when":"flow_start","count":17,"size":8,"content":{"random":{}}}]}`, "count"},
		{"gaps block too long", `{"shaping":1,"prelude":[{"when":"flow_start","count":5,"gap_ms":50,"size":8,"content":{"random":{}}}]}`, "block"},
		{"natural size with size", `{"shaping":1,"prelude":[{"when":"flow_start","size":20,"content":{"stun_binding_request":{}}}]}`, "natural size"},
		{"limits loosen", `{"shaping":1,"limits":{"max_overhead":64}}`, "loosen"},
		{"keyed without key", `{"shaping":1,"framing":{"stages":[{"header":[{"name":"s","bytes":8,"kind":"random"}]},{"cipher":"blake2b256-xor","salt":"s"}]}}`, "declares no key"},
		{"cipher not last", `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"cipher":"blake2b256-xor","salt":"s"},{"header":[{"name":"s","bytes":8,"kind":"random"}]}]}}`, "outermost"},
		{"ctr iv without per-packet field", hdr(`{"name":"c","bytes":4,"kind":"const","value":1},{"name":"ts","bytes":4,"kind":"timestamp","unit":"us"}`, `},{"cipher":"aes-256-ctr","iv":{"header_bytes":[0,8],"block_counter":4}`), "changes on every packet"},
		{"ctr iv too little entropy", hdr(`{"name":"seq","bytes":2,"kind":"counter"}`, `},{"cipher":"aes-256-ctr","iv":{"header_bytes":[0,2],"block_counter":4}`), "at least 32"},
		{"ctr without block counter", hdr(`{"name":"seq","bytes":8,"kind":"counter"}`, `},{"cipher":"aes-256-ctr","iv":{"header_bytes":[0,8],"block_counter":0}`), "block_counter"},
		{"expect overhead wrong", `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"header":[{"name":"s","bytes":8,"kind":"random"}]},{"cipher":"blake2b256-xor","salt":"s"}]},"expect":{"overhead":9}}`, "expect.overhead"},
		{"expect class wrong", `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"header":[{"name":"s","bytes":8,"kind":"random"}]},{"cipher":"blake2b256-xor","salt":"s"}]},"expect":{"class":"engine"}}`, "expect.class"},
		{"reply is data", hdr(`{"name":"t","bytes":1,"kind":"message"},{"name":"r","bytes":4,"kind":"random"}`, `,"messages":{"d":{"value":0,"payload":true},"o":{"value":1}},"handshake":{"responder":[{"on":"o","reply":"d"}]}`), "control message"},
		{"two payload messages", hdr(`{"name":"t","bytes":1,"kind":"message"}`, `,"messages":{"d":{"value":0,"payload":true},"e":{"value":1,"payload":true}}`), "exactly one"},
		{"outer quic without fixed bit", `{"shaping":1,"outer":"quic","framing":{"stages":[{"header":[{"bytes":2,"kind":"random"}]}]}}`, "fixed"},
		{"pad without length field", `{"shaping":1,"framing":{"stages":[{"pad":{"wire_size":100},"header":[{"bytes":2,"kind":"random"}]}]}}`, "length field of padding"},
		{"conn_id without message field", hdr(`{"name":"c","bytes":2,"kind":"conn_id"}`, `,"conn_id":{"initiator_recv":"random","send":"recv"}`), "needs a message field"},
		{"conn_id no way to learn it", hdr(`{"name":"t","bytes":1,"kind":"message"},{"name":"c","bytes":2,"kind":"conn_id"}`, `,"messages":{"d":{"value":0,"payload":true}},"conn_id":{"initiator_recv":"random","send":"recv"}`), "adopt_on"},
		{"conn_id handshake without adopt_on", hdr(`{"name":"t","bytes":1,"kind":"message"},{"name":"c","bytes":2,"kind":"conn_id"}`, `,"messages":{"d":{"value":0,"payload":true},"syn":{"value":4,"conn_id":"recv"},"st":{"value":2}},"conn_id":{"initiator_recv":"random","send":"recv+1"},"handshake":{"initiator":[{"send":"syn","before":"first_data"}],"responder":[{"on":"syn","reply":"st"}]}`), "adopt_on"},
		{"opener without recv", hdr(`{"name":"t","bytes":1,"kind":"message"},{"name":"c","bytes":2,"kind":"conn_id"}`, `,"messages":{"d":{"value":0,"payload":true},"syn":{"value":4},"st":{"value":2}},"conn_id":{"initiator_recv":"random","send":"recv+1"},"handshake":{"initiator":[{"send":"syn","before":"first_data"}],"responder":[{"on":"syn","reply":"st"}]}`), "conn_id recv"},
		{"echo of unknown field", hdr(`{"name":"a","bytes":2,"kind":"echo","of":"zz"}`, ""), "not a field"},
		{"fragment not innermost", `{"shaping":1,"framing":{"stages":[{"header":[{"bytes":1,"kind":"random"}]},{"fragment":{"select":{"byte":0,"mask":128,"equals":128},"count":2,"header":[{"bytes":1,"kind":"const","value":128}],"reassembly":{"ttl_ms":1,"max_per_peer":1,"max_total":1}}}]}}`, "innermost"},
	}
	for _, c := range cases {
		_, err := CompileJSON([]byte(c.spec), CompileOptions{})
		if err == nil {
			t.Errorf("%s: compiled", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

func TestClasses(t *testing.T) {
	want := map[string]Class{
		"pre-initial-junk": ClientOnly, "quicprelude-default": ClientOnly,
		"salamander-compat": StockCompatible, "gecko-compat": StockCompatible,
		"utp-bt": Engine, "webrtc-dtls": Engine, "h3-tagged": Engine,
	}
	for name, c := range want {
		p := mustBuiltin(t, name)
		if p.Class() != c {
			t.Errorf("%s: class %s, want %s", name, p.Class(), c)
		}
		if p.Level() != 1 {
			t.Errorf("%s: level %d", name, p.Level())
		}
	}
	if s, _ := mustBuiltin(t, "gecko-compat").Stock(); s.MinPacketSize != 512 || s.MaxPacketSize != 1200 {
		t.Errorf("gecko stock params %+v", s)
	}
	if !mustBuiltin(t, "h3-tagged").Masquerade() || mustBuiltin(t, "utp-bt").Masquerade() {
		t.Error("masquerade eligibility wrong")
	}
	// The §4.2 Version Negotiation reply is a note, not a warning: any QUIC
	// server replies the same way, so Strict compilation accepts the spec.
	if qp := mustBuiltin(t, "quicprelude-default"); len(qp.Notes()) == 0 || len(qp.Warnings()) != 0 {
		t.Errorf("quicprelude-default: notes %v, warnings %v", qp.Notes(), qp.Warnings())
	}
	if _, err := Compile(mustParse(t, "quicprelude-default"), CompileOptions{Strict: true}); err != nil {
		t.Errorf("strict compile rejected a note: %v", err)
	}
	if _, err := CompileJSON([]byte(`{"shaping":1,"transport":{"quic":{"initial_packet_size":1350}}}`), CompileOptions{Strict: true}); err == nil {
		t.Error("strict compile accepted a real warning")
	}
}

func mustParse(t testing.TB, name string) *Spec {
	b, _ := BuiltinJSON(name)
	s, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestQUICHints(t *testing.T) {
	h := mustBuiltin(t, "utp-bt").QUICHints(false)
	if h.InitialPacketSize != 1212 || !h.DisablePathMTUDiscovery {
		t.Errorf("utp hints %+v", h)
	}
	if mustBuiltin(t, "utp-bt").QUICHints(true).DisablePathMTUDiscovery {
		t.Error("PMTUD disabled despite DF")
	}
}

// pair runs a client flow against a server flow, sans-IO.
type pair struct {
	p    *Program
	c, s *flow
	clk  *fakeClock
	wire [][]byte // every datagram the client sent
	outC Batch
}

func newPair(t testing.TB, p *Program) *pair {
	clk := &fakeClock{t: 1e9}
	_, cc := (&Env{Clock: clk.now}).clock()
	c, err := p.newFlow(Env{Key: testKey, Seed: seed(1), Role: RoleClient}, cc, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.newFlow(Env{Key: testKey, Seed: seed(2), Role: RoleServer}, cc, true)
	if err != nil {
		t.Fatal(err)
	}
	return &pair{p: p, c: c, s: s, clk: clk}
}

// send encodes pkt on the client and decodes every datagram on the server,
// returning the payloads the server delivered and the client's datagrams.
func (pr *pair) send(t testing.TB, pkt []byte) ([][]byte, []Datagram) {
	pr.outC.Reset()
	if err := pr.c.Encode(&pr.outC, pkt, pr.clk.now()); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	dgs := append([]Datagram(nil), pr.outC.d...)
	for _, d := range dgs {
		w := append([]byte(nil), d.B...)
		pr.wire = append(pr.wire, w)
		payload, reply, ok := pr.s.Decode(append([]byte(nil), w...), pr.clk.now())
		if reply != nil {
			if _, _, ok := pr.c.Decode(append([]byte(nil), reply...), pr.clk.now()); ok {
				t.Fatal("a reply delivered a payload")
			}
			if len(reply) > len(w) {
				t.Fatalf("reply %d bytes to a %d-byte datagram", len(reply), len(w))
			}
		}
		if ok {
			got = append(got, append([]byte(nil), payload...))
		}
	}
	return got, dgs
}

// reverse sends pkt from the server back to the client.
func (pr *pair) reverse(t testing.TB, pkt []byte) [][]byte {
	var out Batch
	if err := pr.s.Encode(&out, pkt, pr.clk.now()); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for _, d := range out.d {
		if payload, _, ok := pr.c.Decode(append([]byte(nil), d.B...), pr.clk.now()); ok {
			got = append(got, append([]byte(nil), payload...))
		}
	}
	return got
}

func testPackets() [][]byte {
	pkts := [][]byte{quicInitial(1200), quicInitial(1252)}
	for _, n := range []int{1, 20, 100, 500, 1000, 1200, 1350} {
		pkts = append(pkts, shortHeader(n, byte(n)))
	}
	return pkts
}

// TestRoundTrip checks Decode(Encode(x)) == x in both directions for every
// framing spec, plus the wire-length bound of §3.
func TestRoundTrip(t *testing.T) {
	for _, name := range append(framingSpecs(), "pre-initial-junk", "quicprelude-default") {
		t.Run(name, func(t *testing.T) {
			p := mustBuiltin(t, name)
			pr := newPair(t, p)
			ceiling := 0
			for _, l := range p.layers {
				if l.pad != nil {
					ceiling = max(ceiling, int(l.pad.size.hi))
				}
			}
			for round := 0; round < 3; round++ {
				for _, pkt := range testPackets() {
					pr.clk.advance(1e6)
					got, dgs := pr.send(t, pkt)
					if !p.HasFraming() && len(got) > 0 {
						// A server without framing passes preludes to QUIC,
						// which drops them; the packet is the last datagram.
						got = got[len(got)-1:]
					}
					if len(got) != 1 || !bytes.Equal(got[0], pkt) {
						t.Fatalf("round trip of %d bytes: got %d payloads", len(pkt), len(got))
					}
					if !p.HasFraming() {
						continue
					}
					for _, d := range dgs {
						n := len(d.B)
						if n > max(len(pkt), ceiling)+p.MaxOverhead() {
							t.Fatalf("wire datagram %d bytes for a %d-byte packet (ceiling %d, overhead %d)", n, len(pkt), ceiling, p.MaxOverhead())
						}
					}
					if ceiling == 0 && p.frag == nil {
						last := dgs[len(dgs)-1].B
						if len(last) != len(pkt)+p.MaxOverhead() {
							t.Fatalf("unpadded spec: wire %d, want %d", len(last), len(pkt)+p.MaxOverhead())
						}
					}
					back := pr.reverse(t, pkt)
					if len(back) != 1 || !bytes.Equal(back[0], pkt) {
						t.Fatalf("reverse round trip of %d bytes failed", len(pkt))
					}
				}
			}
		})
	}
}

func TestWrongKeyDrops(t *testing.T) {
	for _, name := range []string{"h3-tagged"} {
		p := mustBuiltin(t, name)
		pr := newPair(t, p)
		other, _ := p.newFlow(Env{Key: []byte("another key entirely, 32 bytes!!"), Seed: seed(3), Role: RoleServer}, pr.c.clk, true)
		var b Batch
		pr.c.Encode(&b, shortHeader(300, 1), pr.clk.now())
		for _, d := range b.d {
			if _, _, ok := other.Decode(append([]byte(nil), d.B...), pr.clk.now()); ok {
				t.Fatalf("%s: wrong key accepted a datagram", name)
			}
		}
	}
}

func TestDeterministic(t *testing.T) {
	for _, name := range append(framingSpecs(), "pre-initial-junk") {
		run := func() [][]byte {
			pr := newPair(t, mustBuiltin(t, name))
			for _, pkt := range testPackets() {
				pr.clk.advance(1e6)
				pr.send(t, pkt)
			}
			return pr.wire
		}
		a, b := run(), run()
		if len(a) != len(b) {
			t.Fatalf("%s: different datagram counts", name)
		}
		for i := range a {
			if !bytes.Equal(a[i], b[i]) {
				t.Fatalf("%s: datagram %d differs with a pinned seed and clock", name, i)
			}
		}
	}
}

func TestNoAllocs(t *testing.T) {
	for _, name := range []string{"pre-initial-junk", "quicprelude-default", "salamander-compat", "utp-bt", "webrtc-dtls", "h3-tagged"} {
		pr := newPair(t, mustBuiltin(t, name))
		pkt := shortHeader(1200, 9)
		var b Batch
		var buf [capWire]byte
		// Warm up: handshake and batch buffers.
		for i := 0; i < 3; i++ {
			b.Reset()
			pr.c.Encode(&b, pkt, pr.clk.now())
		}
		enc := testing.AllocsPerRun(200, func() {
			b.Reset()
			pr.c.Encode(&b, pkt, pr.clk.now())
		})
		w := append([]byte(nil), b.d[len(b.d)-1].B...)
		dec := testing.AllocsPerRun(200, func() {
			n := copy(buf[:], w)
			pr.s.Decode(buf[:n], pr.clk.now())
		})
		if enc != 0 || dec != 0 {
			t.Errorf("%s: %v allocs per Encode, %v per Decode", name, enc, dec)
		}
	}
}

func TestPreInitialJunk(t *testing.T) {
	p := mustBuiltin(t, "pre-initial-junk")
	pr := newPair(t, p)
	_, dgs := pr.send(t, quicInitial(1200))
	if len(dgs) != 2 {
		t.Fatalf("first write sent %d datagrams, want junk + Initial", len(dgs))
	}
	j := dgs[0].B
	if len(j) < 8 || len(j) > 64 || j[0]&0x80 == 0 {
		t.Fatalf("junk is %d bytes, first byte %#x", len(j), j[0])
	}
	if _, dgs = pr.send(t, quicInitial(1200)); len(dgs) != 1 {
		t.Fatalf("second write sent %d datagrams", len(dgs))
	}
	// A fresh flow (a new socket, as on each port hop) junks again.
	if _, dgs = newPair(t, p).send(t, shortHeader(50, 1)); len(dgs) != 2 {
		t.Fatal("new flow did not send junk")
	}
}

func TestQUICPrelude(t *testing.T) {
	p := mustBuiltin(t, "quicprelude-default")
	pr := newPair(t, p)
	pkt := quicInitial(1252)
	_, dgs := pr.send(t, pkt)
	if len(dgs) != 2 {
		t.Fatalf("Initial got %d datagrams, want prelude + Initial", len(dgs))
	}
	pre := dgs[0].B
	if len(pre) != len(pkt) {
		t.Fatalf("prelude is %d bytes, want match_next %d", len(pre), len(pkt))
	}
	v := binary.BigEndian.Uint32(pre[1:5])
	if pre[0]&0xf0 != 0xc0 || v&0x0f0f0f0f != 0x0a0a0a0a {
		t.Fatalf("prelude header %#x version %#x is not a reserved-version Initial", pre[0], v)
	}
	if end, ok := longPacketEnd(pre); !ok || end != len(pre) {
		t.Fatal("prelude Initial does not parse")
	}
	// Datagrams that can't carry a ClientHello get none.
	coalesced := quicInitial(1300)
	binary.BigEndian.PutUint16(coalesced[24:], uint16(1200-26)|0x4000)
	hs := coalesced[1200:]
	hs[0] = 0xe0
	binary.BigEndian.PutUint32(hs[1:], quicVersion1)
	for name, d := range map[string][]byte{
		"short":           quicInitial(1199),
		"short header":    shortHeader(1300, 1),
		"coalesced":       coalesced,
		"unknown version": func() []byte { b := quicInitial(1250); b[1] = 0x55; return b }(),
	} {
		if _, dgs := pr.send(t, d); len(dgs) != 1 {
			t.Errorf("%s: got a prelude", name)
		}
	}
}

func TestPeriodicPrelude(t *testing.T) {
	p := mustBuiltin(t, "webrtc-dtls")
	pr := newPair(t, p)
	_, dgs := pr.send(t, quicInitial(1200))
	stun := 0
	for _, d := range dgs {
		if len(d.B) == 20 && binary.BigEndian.Uint32(d.B[4:]) == 0x2112a442 {
			stun++
		}
	}
	if stun < 1 || stun > 2 {
		t.Fatalf("flow start sent %d STUN requests", stun)
	}
	next := pr.c.NextTimer()
	if next == 0 {
		t.Fatal("no periodic timer while active")
	}
	pr.clk.t = next
	var b Batch
	pr.c.Tick(&b, pr.clk.now())
	if b.Len() != 1 || len(b.d[0].B) != 20 {
		t.Fatalf("tick sent %d datagrams", b.Len())
	}
	// Idle for longer than while_active_ms: the timer stops.
	pr.clk.advance(120e9)
	b.Reset()
	pr.c.Tick(&b, pr.clk.now())
	if b.Len() != 0 || pr.c.NextTimer() != 0 {
		t.Fatal("an idle flow kept injecting")
	}
}

func TestPreludeBudget(t *testing.T) {
	js := `{"shaping":1,"prelude":[{"when":{"every_packets":1},"count":16,"size":4096,"content":{"random":{}}}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Fatal("size over the wire cap compiled")
	}
	js = `{"shaping":1,"prelude":[{"when":{"every_packets":1},"count":16,"size":2000,"content":{"random":{}}}]}`
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	injected, bytesInj := 0, 0
	for i := 0; i < 20; i++ {
		_, dgs := pr.send(t, shortHeader(100, 1))
		for _, d := range dgs[:len(dgs)-1] {
			injected++
			bytesInj += len(d.B)
		}
	}
	if injected > capPreludePerFlow || bytesInj > capPreludeBytesPerFlow {
		t.Fatalf("injected %d datagrams, %d bytes: over the per-flow budget", injected, bytesInj)
	}
}

func TestSimultaneousOpen(t *testing.T) {
	p := mustBuiltin(t, "utp-bt")
	clk := &fakeClock{t: 1e9}
	_, cc := (&Env{Clock: clk.now}).clock()
	a, _ := p.newFlow(Env{Key: testKey, Seed: seed(5), Role: RolePeer}, cc, true)
	b, _ := p.newFlow(Env{Key: testKey, Seed: seed(6), Role: RolePeer}, cc, true)
	var oa, ob Batch
	a.Encode(&oa, shortHeader(100, 1), clk.now())
	b.Encode(&ob, shortHeader(100, 2), clk.now())
	deliver := func(dst *flow, src *flow, batch *Batch) int {
		n := 0
		for _, d := range batch.d {
			_, reply, ok := dst.Decode(append([]byte(nil), d.B...), clk.now())
			if ok {
				n++
			}
			if reply != nil {
				src.Decode(append([]byte(nil), reply...), clk.now())
			}
		}
		return n
	}
	// Both SYNs cross; one side adopts the lower ID, then data flows.
	deliver(a, b, &ob)
	deliver(b, a, &oa)
	oa.Reset()
	ob.Reset()
	a.Encode(&oa, shortHeader(100, 3), clk.now())
	b.Encode(&ob, shortHeader(100, 4), clk.now())
	if deliver(b, a, &oa) != 1 || deliver(a, b, &ob) != 1 {
		t.Fatal("data did not flow after a simultaneous open")
	}
}

func TestNoSyscallConn(t *testing.T) {
	for _, v := range []any{&Conn{}, &PacketConn{}, &DeadPacketConn{}} {
		if _, ok := v.(syscall.Conn); ok {
			t.Errorf("%T implements syscall.Conn; quic-go would bypass the shaping", v)
		}
		if _, ok := v.(interface{ Upstream() any }); ok {
			t.Errorf("%T exposes Upstream", v)
		}
	}
}

func TestKeyRequired(t *testing.T) {
	if _, err := mustBuiltin(t, "utp-bt").NewFlow(Env{}); err == nil {
		t.Fatal("keyed spec ran without a key")
	}
	if _, err := mustBuiltin(t, "pre-initial-junk").NewFlow(Env{}); err != nil {
		t.Fatal(err)
	}
	// aes-256-ctr with a raw kdf needs exactly 32 bytes.
	js := `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"header":[{"name":"n","bytes":8,"kind":"counter","start":"random"}]},{"cipher":"aes-256-ctr","iv":{"header_bytes":[0,8],"block_counter":4}}]}}`
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.NewFlow(Env{Key: []byte("short")}); err == nil {
		t.Fatal("aes ran with a 5-byte raw key")
	}
}

func TestSipHashVector(t *testing.T) {
	// Reference vector from the SipHash paper: key 00..0f, message 00..0e.
	var k [16]byte
	for i := range k {
		k[i] = byte(i)
	}
	msg := make([]byte, 15)
	for i := range msg {
		msg[i] = byte(i)
	}
	k0, k1 := binary.LittleEndian.Uint64(k[:]), binary.LittleEndian.Uint64(k[8:])
	const want uint64 = 0xa129ca6149be45e5
	for split := 0; split <= len(msg); split++ {
		if got := siphash24(k0, k1, msg[:split], msg[split:]); got != want {
			t.Fatalf("split %d: %#x, want %#x", split, got, want)
		}
	}
}

func TestCTRMatchesStdlib(t *testing.T) {
	k, _ := mustBuiltin(t, "utp-bt").deriveKeys(testKey)
	var iv [16]byte
	iv[15] = 0xfe // exercise the counter carry
	iv[14] = 0xff
	// Both paths: the block loop (short, or a nonzero counter start) and
	// the GCM keystream path, with a sentinel past the payload that must
	// survive the GCM tag.
	for _, n := range []int{5, 64, 65, 100, 1200} {
		for _, ivc := range [][16]byte{iv, {1, 2, 3}} {
			mem := bytes.Repeat([]byte{0x5a}, n+16)
			buf := mem[:n]
			want := bytes.Clone(buf)
			stdCTR(k, ivc, want)
			xorCTR(k, &ivc, buf, new(scratch))
			if !bytes.Equal(buf, want) {
				t.Fatalf("%d bytes, iv %x: xorCTR differs from crypto/cipher CTR", n, ivc)
			}
			if !bytes.Equal(mem[n:], bytes.Repeat([]byte{0x5a}, 16)) {
				t.Fatalf("%d bytes: xorCTR clobbered the bytes past the payload", n)
			}
		}
	}
}

// TestPeerStateSize holds the §5 bound: 4096 peers cost about half a MiB.
func TestPeerStateSize(t *testing.T) {
	if n := unsafe.Sizeof(peerState{}); n > 128 {
		t.Fatalf("peerState is %d bytes, over the 128-byte bound", n)
	}
}

// TestHashFollowsMutation: a spec changed after parsing gets a new identity.
func TestHashFollowsMutation(t *testing.T) {
	s := mustParse(t, "utp-bt")
	a, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.Key.Info = "something else "
	b, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash() == b.Hash() || !strings.Contains(string(b.CanonicalJSON()), "something else") {
		t.Fatal("a modified spec kept its old hash")
	}
	// The canonical form recompiles to the same program.
	c, err := CompileJSON(b.CanonicalJSON(), CompileOptions{})
	if err != nil || c.Hash() != b.Hash() {
		t.Fatalf("canonical JSON does not round-trip: %v", err)
	}
}

// TestCanonicalRoundTrip: every built-in's canonical JSON parses and
// compiles back to the same hash, so the canonical form is a spec.
func TestCanonicalRoundTrip(t *testing.T) {
	for _, n := range BuiltinNames() {
		p := mustBuiltin(t, n)
		q, err := CompileJSON(p.CanonicalJSON(), CompileOptions{})
		if err != nil {
			t.Fatalf("%s: %v\n%s", n, err, p.CanonicalJSON())
		}
		if q.Hash() != p.Hash() {
			t.Fatalf("%s: hash changed through canonical JSON", n)
		}
	}
}
