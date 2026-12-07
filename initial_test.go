package glamour

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// RFC 9001 Appendix A.1 and RFC 9369 Appendix A.1.
func TestInitialKeyVectors(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	for _, tc := range []struct {
		version     uint32
		key, iv, hp string
	}{
		{quicVersion1, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{quicVersion2, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
	} {
		key, iv, hp := clientInitialSecrets(tc.version, dcid)
		if hex.EncodeToString(key) != tc.key || hex.EncodeToString(iv) != tc.iv || hex.EncodeToString(hp) != tc.hp {
			t.Errorf("version %#x: key %x iv %x hp %x", tc.version, key, iv, hp)
		}
	}
}

const testSNI = "blocked.example.com"

// testClientHello is a minimal ClientHello with a server_name and a padding
// extension of extra bytes.
func testClientHello(extra int) []byte {
	var exts []byte
	name := []byte(testSNI)
	sni := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(name)))
	sni = append(sni, name...)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b) // supported_versions first, so the SNI isn't at a fixed spot
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)
	exts = binary.BigEndian.AppendUint16(exts, 0)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sni)))
	exts = append(exts, sni...)
	exts = binary.BigEndian.AppendUint16(exts, 0x0015)
	exts = binary.BigEndian.AppendUint16(exts, uint16(extra))
	exts = append(exts, make([]byte, extra)...)

	body := []byte{0x03, 0x03}
	body = append(body, bytes.Repeat([]byte{0x5a}, 32)...)
	body = append(body, 0)                            // session id
	body = append(body, 0, 4, 0x13, 0x01, 0x13, 0x02) // cipher suites
	body = append(body, 1, 0)                         // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	m := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(m, body...)
}

var testDCID = []byte{1, 2, 3, 4, 5, 6, 7, 8}

// buildInitial seals frames (plus PADDING up to size) as a client Initial of
// the given version, the way a QUIC stack would.
func buildInitial(t testing.TB, version uint32, frames []byte, size int) []byte {
	t.Helper()
	k, err := newInitialKeys(version, testDCID)
	if err != nil {
		t.Fatal(err)
	}
	typ := byte(0xc0)
	if version == quicVersion2 {
		typ = 0xd0
	}
	hdr := []byte{typ | 0x01} // 2-byte packet number
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(hdr, byte(len(testDCID)))
	hdr = append(hdr, testDCID...)
	hdr = append(hdr, 4, 9, 9, 9, 9) // scid
	hdr = append(hdr, 0)             // token
	lenOff := len(hdr)
	hdr = append(hdr, 0, 0, 0, 7) // length placeholder, packet number 7
	pt := append([]byte(nil), frames...)
	if n := size - len(hdr) - len(pt) - 16; n > 0 {
		pt = append(pt, make([]byte, n)...)
	}
	putVarintWidth(hdr[lenOff:lenOff+2], 2+len(pt)+16)
	out := make([]byte, len(hdr)+len(pt)+16)
	n := k.seal(out, hdr, 2, 7, pt)
	return out[:n]
}

func cryptoFrame(off int, data []byte) []byte {
	b := appendVarint([]byte{0x06}, off)
	b = appendVarint(b, len(data))
	return append(b, data...)
}

// openInitial decrypts a client Initial and returns its frames.
func openInitial(t testing.TB, version uint32, d []byte) []iframe {
	t.Helper()
	fr, err := tryOpenInitial(version, d)
	if err != "" {
		t.Fatal(err)
	}
	return fr
}

func tryOpenInitial(version uint32, d []byte) ([]iframe, string) {
	h, ok := parseInitialHeader(d)
	if !ok {
		return nil, "unparseable Initial"
	}
	k, _ := newInitialKeys(version, h.dcid)
	cp := append([]byte(nil), d...)
	pt, _, ok := k.open(cp, h, make([]byte, capWire))
	if !ok {
		return nil, "rewritten Initial does not decrypt"
	}
	var s initialState
	n, ok := s.parseFrames(pt)
	if !ok {
		return nil, "rewritten Initial has unparseable frames"
	}
	out := make([]iframe, n)
	for i, fr := range s.frames[:n] {
		out[i] = iframe{kind: fr.kind, off: fr.off, data: append([]byte(nil), fr.data...)}
	}
	return out, ""
}

func stream(t testing.TB, frames []iframe) []byte {
	t.Helper()
	var b []byte
	for _, fr := range frames {
		if fr.kind != 0x06 {
			continue
		}
		if end := fr.off + len(fr.data); end > len(b) {
			b = append(b, make([]byte, end-len(b))...)
		}
		copy(b[fr.off:], fr.data)
	}
	return b
}

func clientFlow(t testing.TB, spec string, seed byte) *flow {
	t.Helper()
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var s [32]byte
	s[0] = seed
	f, err := p.newFlow(Env{Role: RoleClient, Seed: &s}, clock{}, false)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func encodeOne(t testing.TB, f *flow, pkt []byte) []byte {
	t.Helper()
	var b Batch
	if err := f.Encode(&b, pkt, 1); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 1 {
		t.Fatalf("%d datagrams", b.Len())
	}
	return b.At(0).B
}

const splitSpec = `{"shaping": 1, "initial": {"crypto": {"pieces": {"uniform": [2, 6]}, "split_sni": true, "order": "shuffle"}, "ping": {"uniform": [0, 2]}}}`

func TestInitialSplitRoundTrip(t *testing.T) {
	ch := testClientHello(300)
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		for seed := byte(0); seed < 64; seed++ {
			pkt := buildInitial(t, version, cryptoFrame(0, ch), 1252)
			orig := append([]byte(nil), pkt...)
			f := clientFlow(t, splitSpec, seed)
			got := encodeOne(t, f, pkt)
			if !bytes.Equal(pkt, orig) {
				t.Fatal("rewrite changed the caller's packet")
			}
			if len(got) != len(pkt) {
				t.Fatalf("length %d, want %d: there was PADDING to spend", len(got), len(pkt))
			}
			frames := openInitial(t, version, got)
			if !bytes.Equal(stream(t, frames), ch) {
				t.Fatal("CRYPTO stream changed")
			}
			n := 0
			for _, fr := range frames {
				if fr.kind == 0x06 {
					n++
					if bytes.Contains(fr.data, []byte(testSNI)) {
						t.Fatalf("seed %d: a CRYPTO frame carries the whole SNI", seed)
					}
				}
			}
			if n < 2 || n > 6 {
				t.Fatalf("%d CRYPTO frames", n)
			}
		}
	}
}

// A packet QUIC filled with CRYPTO data has no PADDING to spend, so the
// rewrite grows it, by no more than the compiled growth.
func TestInitialGrowsWithinBudget(t *testing.T) {
	p, _ := CompileJSON([]byte(splitSpec), CompileOptions{})
	// QUIC honoured the size hint: a full packet with room to grow.
	ch := testClientHello(1040)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 0)
	if len(pkt)+p.initialGrowth() > 1232 {
		t.Fatalf("test packet is %d bytes, leaving no room for %d bytes of growth", len(pkt), p.initialGrowth())
	}
	for seed := byte(0); seed < 32; seed++ {
		got := encodeOne(t, clientFlow(t, splitSpec, seed), pkt)
		if len(got) <= len(pkt) || len(got) > len(pkt)+p.initialGrowth() {
			t.Fatalf("seed %d: length %d from %d, want growth in (0, %d]", seed, len(got), len(pkt), p.initialGrowth())
		}
		fr := openInitial(t, quicVersion1, got)
		if !bytes.Equal(stream(t, fr), ch) {
			t.Fatal("CRYPTO stream changed")
		}
		if n := countKind(fr, 0x06); n < 2 {
			t.Fatalf("seed %d: %d CRYPTO frames", seed, n)
		}
	}
	// A stack that ignores the size hint and fills 1250 bytes gets no growth.
	big := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(1150)), 0)
	if len(big) <= 1232 {
		t.Fatalf("test packet is %d bytes", len(big))
	}
	for seed := byte(0); seed < 16; seed++ {
		if got := encodeOne(t, clientFlow(t, splitSpec, seed), big); len(got) != len(big) {
			t.Fatalf("a %d-byte Initial became %d bytes", len(big), len(got))
		}
	}
	if h := p.QUICHints(true); int(h.InitialPacketSize)+p.initialGrowth() > 1232 {
		t.Fatalf("initial packet size %d leaves no room for %d bytes of growth", h.InitialPacketSize, p.initialGrowth())
	}
}

func countKind(frames []iframe, kind byte) int {
	n := 0
	for _, fr := range frames {
		if fr.kind == kind {
			n++
		}
	}
	return n
}

func cryptoOffsets(frames []iframe) []int {
	var o []int
	for _, fr := range frames {
		if fr.kind == 0x06 {
			o = append(o, fr.off)
		}
	}
	return o
}

func TestInitialOrderAndPings(t *testing.T) {
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	spec := func(order string) string {
		return `{"shaping": 1, "initial": {"crypto": {"pieces": 4, "order": "` + order + `"}, "ping": 2}}`
	}
	shuffled := false
	for seed := byte(0); seed < 16; seed++ {
		for _, order := range []string{"keep", "reverse", "shuffle"} {
			fr := openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec(order), seed), pkt))
			if n := countKind(fr, 0x01); n != 2 {
				t.Fatalf("%s: %d PINGs, want 2", order, n)
			}
			o := cryptoOffsets(fr)
			if len(o) != 4 {
				t.Fatalf("%s: %d CRYPTO frames, want 4", order, len(o))
			}
			asc, desc := true, true
			for i := 1; i < len(o); i++ {
				asc = asc && o[i] > o[i-1]
				desc = desc && o[i] < o[i-1]
			}
			switch {
			case order == "keep" && !asc:
				t.Fatalf("keep: offsets %v", o)
			case order == "reverse" && !desc:
				t.Fatalf("reverse: offsets %v", o)
			case order == "shuffle" && !asc && !desc:
				shuffled = true
			}
		}
	}
	if !shuffled {
		t.Fatal("shuffle never produced an order other than ascending or descending")
	}
}

// split_sni cuts the name even when QUIC already wrote more CRYPTO frames
// than pieces asks for, if one of them holds the whole name.
func TestInitialSplitSNIWithExistingFrames(t *testing.T) {
	ch := testClientHello(300)
	lo, hi, _ := sniRange(ch)
	a, b := lo-10, hi+10 // the name sits whole in the middle frame
	frames := append(append(cryptoFrame(0, ch[:a]), cryptoFrame(a, ch[a:b])...), cryptoFrame(b, ch[b:])...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	spec := `{"shaping": 1, "initial": {"crypto": {"pieces": 2, "split_sni": true}}}`
	for seed := byte(0); seed < 16; seed++ {
		fr := openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, seed), pkt))
		for _, f := range fr {
			if f.kind == 0x06 && bytes.Contains(f.data, []byte(testSNI)) {
				t.Fatalf("seed %d: a frame still holds the whole SNI", seed)
			}
		}
		if !bytes.Equal(stream(t, fr), ch) {
			t.Fatal("CRYPTO stream changed")
		}
	}
}

// Two Initials encoded into one Batch without a Reset keep their own bytes:
// a rewritten datagram doesn't alias the flow's scratch space.
func TestInitialBatchAppend(t *testing.T) {
	f := clientFlow(t, splitSpec, 1)
	ch1, ch2 := testClientHello(300), testClientHello(310)
	var b Batch
	for _, ch := range [][]byte{ch1, ch2} {
		if err := f.Encode(&b, buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252), 1); err != nil {
			t.Fatal(err)
		}
	}
	if b.Len() != 2 {
		t.Fatalf("%d datagrams", b.Len())
	}
	for i, ch := range [][]byte{ch1, ch2} {
		if !bytes.Equal(stream(t, openInitial(t, quicVersion1, b.At(i).B)), ch) {
			t.Fatalf("datagram %d carries the wrong CRYPTO stream", i)
		}
	}
}

// A ClientHello QUIC already split across frames and packets (a large key
// share) keeps every byte at its offset, and an ACK in the packet survives.
func TestInitialKeepsOtherFrames(t *testing.T) {
	ch := testClientHello(900)
	ack := []byte{0x02, 0x00, 0x00, 0x00, 0x00}
	frames := append(append(append([]byte{}, ack...), cryptoFrame(600, ch[600:])...), cryptoFrame(0, ch[:600])...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	got := encodeOne(t, clientFlow(t, splitSpec, 3), pkt)
	fr := openInitial(t, quicVersion1, got)
	if fr[0].kind != 0x02 || !bytes.Equal(fr[0].data, ack) {
		t.Fatal("ACK frame lost or moved")
	}
	if !bytes.Equal(stream(t, fr), ch) {
		t.Fatal("CRYPTO stream changed")
	}
}

// A packet near the frame cap is sent whole rather than losing a piece.
func TestInitialFrameCap(t *testing.T) {
	ch := testClientHello(300)
	frames := append(bytes.Repeat([]byte{0x01}, capInitialFrames-2), cryptoFrame(0, ch)...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	for seed := byte(0); seed < 32; seed++ {
		got := encodeOne(t, clientFlow(t, splitSpec, seed), pkt)
		if !bytes.Equal(got, pkt) && !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
			t.Fatalf("seed %d: CRYPTO stream changed", seed)
		}
	}
}

func TestInitialPassthrough(t *testing.T) {
	f := clientFlow(t, splitSpec, 1)
	ch := testClientHello(300)
	good := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)

	wrongKeys := append([]byte(nil), good...)
	wrongKeys[6] ^= 1 // the DCID no longer derives the keys it was sealed with
	unknownFrame := buildInitial(t, quicVersion1, append([]byte{0x08}, cryptoFrame(0, ch)...), 1252)
	handshake := append([]byte(nil), good...)
	handshake[0] = 0xe1
	for name, pkt := range map[string][]byte{
		"short header":  {0x41, 1, 2, 3, 4, 5},
		"empty":         {},
		"wrong keys":    wrongKeys,
		"unknown frame": unknownFrame,
		"handshake":     handshake,
		"truncated":     good[:40],
		"v1 type, v2":   append([]byte{0xc1, 0x6b, 0x33, 0x43, 0xcf}, good[5:]...),
	} {
		if got := encodeOne(t, f, pkt); !bytes.Equal(got, pkt) {
			t.Errorf("%s: rewritten", name)
		}
	}
}

// Coalesced packets after the Initial go out byte for byte.
func TestInitialCoalescedTail(t *testing.T) {
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(300)), 1000)
	tail := bytes.Repeat([]byte{0xee}, 200)
	tail[0] = 0xd0
	got := encodeOne(t, clientFlow(t, splitSpec, 2), append(append([]byte{}, pkt...), tail...))
	if !bytes.HasSuffix(got, tail) {
		t.Fatal("coalesced packet changed")
	}
	if !bytes.Equal(stream(t, openInitial(t, quicVersion1, got[:len(got)-len(tail)])), testClientHello(300)) {
		t.Fatal("CRYPTO stream changed")
	}
}

func TestInitialCompileErrors(t *testing.T) {
	for _, tc := range []struct{ initial, want string }{
		{`{}`, "no operations"},
		{`{"crypto": {}}`, "no operations"},
		{`{"crypto": {"pieces": 9}}`, "1–8"},
		{`{"crypto": {"pieces": 0}}`, "1–8"},
		{`{"crypto": {"pieces": 1, "split_sni": true}}`, "at least 2"},
		{`{"crypto": {"pieces": {"uniform": [1, 3]}, "split_sni": true}}`, "at least 2"},
		{`{"crypto": {"order": "sideways"}}`, "unknown value"},
		{`{"ping": 5}`, "0–4"},
		{`{"crypto": {"pieces": 2}, "bogus": {}}`, "unknown field"},
		{`{"header": {"reserved_bits": 0}}`, "1–3"},
		{`{"header": {"reserved_bits": 4}}`, "1–3"},
		{`{"ack": {"largest": 1000}}`, "65536"},
		{`{"ack": {"largest": 100000, "ranges": 5}}`, "0–4"},
		{`{"decoy": [{"offset": 100, "size": 8}]}`, "8192 or more"},
		{`{"decoy": [{"offset": 16380, "size": 8}]}`, "at most 16383"},
		{`{"decoy": [{"offset": {"uniform": [9000, 9223372036854775807]}, "size": 8}]}`, "at most 16383"},
		{`{"decoy": [{"offset": 9000}]}`, "needs size or client_hello"},
		{`{"decoy": [{"offset": 9000, "size": 8, "client_hello": {"sni": "a.example"}}]}`, "replaces size"},
		{`{"decoy": [{"offset": 9000, "client_hello": {"sni": "a b"}}]}`, "hostname"},
		{`{"decoy": [{"offset": 9000, "size": 8, "fill": "ones"}]}`, "unknown value"},
		{`{"decoy": [{"offset": 9000, "size": 8, "at": "middle"}]}`, "unknown value"},
		{`{"decoy": [{"offset": 9000, "size": 8}, {"offset": 9000, "size": 8}, {"offset": 9000, "size": 8}]}`, "over the cap"},
	} {
		_, err := CompileJSON([]byte(`{"shaping": 1, "initial": `+tc.initial+`}`), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.initial, err, tc.want)
		}
	}
	// More growth than can be reserved is an error for a client_only spec,
	// and a note for an engine one, whose fallback keeps its engine
	// operations: the rest must come from PADDING.
	if _, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"crypto": {"pieces": 8}}}`), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "over the cap") {
		t.Errorf("client_only pieces 8: %v", err)
	}
	engine8 := `{"shaping": 1, "initial": {"crypto": {"pieces": 8}, "header": {"reserved_bits": 1}}}`
	if p, err := CompileJSON([]byte(engine8), CompileOptions{Strict: true}); err != nil || !slices.ContainsFunc(p.Notes(), func(n string) bool { return strings.Contains(n, "PADDING") }) {
		t.Errorf("engine pieces 8, strict: %v", err)
	}
	if _, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"crypto": {"pieces": 9}}, "framing": {"stages": [{"header": [{"kind": "random", "bytes": 8}]}, {"cipher": "blake2b256-xor"}]}, "key": {"kdf": "raw"}}`), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "framing") {
		t.Errorf("bad pieces with framing: %v", err)
	}
	if p, err := CompileJSON([]byte(engine8), CompileOptions{}); err != nil || p.initialGrowth() != capInitialGrowth || !strings.Contains(p.Explain(), "at most 35 bytes, 32 of them reserved") {
		t.Errorf("engine pieces 8: %v", err)
	}
	if _, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"ping": 1},
		"framing": {"stages": [{"header": [{"kind": "random", "bytes": 8}]}, {"cipher": "blake2b256-xor"}]}, "key": {"kdf": "raw"}}`), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "framing") {
		t.Errorf("initial with framing: %v", err)
	}
	p, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"crypto": {"order": "reverse"}}}`), CompileOptions{})
	if err != nil || p.Class() != ClientOnly || p.initialGrowth() != 0 {
		t.Fatalf("reorder only: %v, class %v, growth %d", err, p.Class(), p.initialGrowth())
	}
}

// Rewriting runs only on Initials; every other packet stays allocation-free.
func TestInitialShortHeaderAllocs(t *testing.T) {
	f := clientFlow(t, splitSpec, 1)
	pkt := bytes.Repeat([]byte{0x41}, 1200)
	var b Batch
	encode := func() {
		b.Reset()
		if err := f.Encode(&b, pkt, 1); err != nil {
			t.Fatal(err)
		}
	}
	encode()
	if a := testing.AllocsPerRun(100, encode); a != 0 {
		t.Fatalf("%v allocations per short-header packet", a)
	}
}

func FuzzInitialRewrite(f *testing.F) {
	f.Add(buildInitial(f, quicVersion1, cryptoFrame(0, testClientHello(300)), 1252))
	f.Add(buildInitial(f, quicVersion2, cryptoFrame(0, testClientHello(1100)), 0))
	fl := clientFlow(f, splitSpec, 1)
	f.Fuzz(func(t *testing.T, d []byte) {
		var b Batch
		if err := fl.Encode(&b, d, 1); err != nil {
			return
		}
		if b.Len() != 1 || len(b.At(0).B) > len(d)+capInitialGrowth {
			t.Fatalf("%d datagrams, %d bytes from %d", b.Len(), len(b.At(0).B), len(d))
		}
	})
}

// FuzzInitialFrames seals arbitrary plaintext as a real Initial, so the
// fuzzer reaches the frame parser and planner, and checks a rewrite never
// changes the CRYPTO stream or the non-CRYPTO frames.
func FuzzInitialFrames(f *testing.F) {
	ch := testClientHello(300)
	f.Add(cryptoFrame(0, ch))
	f.Add(append([]byte{0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x02, 0x01}, cryptoFrame(0, ch)...))
	f.Add(append(cryptoFrame(200, ch[200:]), append([]byte{0x01, 0x00, 0x00}, cryptoFrame(0, ch[:200])...)...))
	f.Add(append([]byte{0x1c, 0x01, 0x00, 0x02, 'n', 'o'}, cryptoFrame(0, ch[:40])...))
	fl := clientFlow(f, splitSpec, 1)
	f.Fuzz(func(t *testing.T, frames []byte) {
		if len(frames) > 1150 {
			return
		}
		pkt := buildInitial(t, quicVersion1, frames, 1252)
		var b Batch
		if err := fl.Encode(&b, pkt, 1); err != nil {
			t.Fatal(err)
		}
		got := b.At(0).B
		if bytes.Equal(got, pkt) {
			return
		}
		if len(got) > len(pkt)+capInitialGrowth {
			t.Fatalf("grew %d bytes", len(got)-len(pkt))
		}
		// openInitial fails the test if QUIC's own packet didn't parse.
		want := openInitial(t, quicVersion1, pkt)
		have := openInitial(t, quicVersion1, got)
		if !bytes.Equal(stream(t, have), stream(t, want)) {
			t.Fatal("CRYPTO stream changed")
		}
		var a, c [][]byte
		for _, fr := range want {
			if fr.kind != 0x06 && fr.kind != 0x01 {
				a = append(a, fr.data)
			}
		}
		for _, fr := range have {
			if fr.kind != 0x06 && fr.kind != 0x01 {
				c = append(c, fr.data)
			}
		}
		if len(a) != len(c) {
			t.Fatalf("%d other frames became %d", len(a), len(c))
		}
		for i := range a {
			if !bytes.Equal(a[i], c[i]) {
				t.Fatal("a non-CRYPTO frame changed")
			}
		}
	})
}

// A large initial_packet_size takes room from the rewrite, which never grows
// an Initial past 1232 bytes, so it is a note; only the size itself, plus
// framing overhead, can be too big for the path.
func TestInitialSizeNotes(t *testing.T) {
	for _, tc := range []struct {
		size        int
		note, warns bool
	}{
		{1230, false, false},
		{1231, true, false},
		{1232, true, false},
		{1233, true, true},
	} {
		js := fmt.Sprintf(`{"shaping": 1, "initial": {"ping": 2}, "transport": {"quic": {"initial_packet_size": %d}}}`, tc.size)
		p, err := CompileJSON([]byte(js), CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		note := slices.ContainsFunc(p.Notes(), func(n string) bool { return strings.Contains(n, "Initial rewrites") })
		if note != tc.note || (len(p.Warnings()) > 0) != tc.warns {
			t.Errorf("size %d: notes %q, warnings %q", tc.size, p.Notes(), p.Warnings())
		}
	}
}

func TestInitialExplain(t *testing.T) {
	p, err := Builtin("initial-split")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"initial:     client Initials rewritten", "one cut inside the SNI", "order shuffle", "PING"} {
		if !strings.Contains(p.Explain(), want) {
			t.Errorf("Explain lacks %q:\n%s", want, p.Explain())
		}
	}
	if p, _ := Builtin("pre-initial-junk"); strings.Contains(p.Explain(), "initial:     ") {
		t.Errorf("pre-initial-junk explains an Initial rewrite:\n%s", p.Explain())
	}
}

// A packet that can't take every drawn piece and PING goes out as QUIC wrote
// it, rather than with a weaker rewrite than the spec asked for; only an
// engine spec falls back, to a plan with no cuts or PINGs at all.
func TestInitialAllOrNothing(t *testing.T) {
	pings := `{"shaping": 1, "initial": {"crypto": {"pieces": 2}, "ping": 2}}`
	nearCap := buildInitial(t, quicVersion1, append(bytes.Repeat([]byte{0x01}, capInitialFrames-3), cryptoFrame(0, testClientHello(300))...), 1252)
	pieces := `{"shaping": 1, "initial": {"crypto": {"pieces": 4}, "ping": 1}}`
	tiny := buildInitial(t, quicVersion1, cryptoFrame(0, []byte{0x01, 0x00}), 1252)
	for seed := byte(0); seed < 16; seed++ {
		if got := encodeOne(t, clientFlow(t, pings, seed), nearCap); !bytes.Equal(got, nearCap) {
			t.Fatalf("seed %d: 31 frames plus 2 PINGs rewritten with fewer PINGs", seed)
		}
		if got := encodeOne(t, clientFlow(t, pieces, seed), tiny); !bytes.Equal(got, tiny) {
			t.Fatalf("seed %d: a 2-byte CRYPTO frame rewritten short of 4 pieces", seed)
		}
	}
	// One frame fewer, and both PINGs fit.
	fits := buildInitial(t, quicVersion1, append(bytes.Repeat([]byte{0x01}, capInitialFrames-4), cryptoFrame(0, testClientHello(300))...), 1252)
	got := openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, pings, 0), fits))
	if n := countKind(got, 0x01); n != capInitialFrames-4+2 {
		t.Fatalf("%d PINGs, want %d", n, capInitialFrames-4+2)
	}
}

const engineSpec = `{"shaping": 1, "initial": {
	"header": {"reserved_bits": 3},
	"ack": {"largest": {"uniform": [65536, 10000000]}, "ranges": {"uniform": [0, 2]}},
	"decoy": [{"offset": {"uniform": [8192, 12000]}, "client_hello": {"sni": "allowed.example"}},
	          {"offset": 12288, "size": {"uniform": [1, 64]}, "fill": "zero", "at": "last"}],
	"crypto": {"pieces": {"uniform": [2, 3]}, "split_sni": true, "order": "shuffle"}
}}`

// firstByte returns an Initial's first byte with header protection removed.
func firstByte(t testing.TB, version uint32, d []byte) byte {
	t.Helper()
	h, _ := parseInitialHeader(d)
	k, _ := newInitialKeys(version, h.dcid)
	cp := append([]byte(nil), d...)
	if _, _, ok := k.open(cp, h, make([]byte, capWire)); !ok {
		t.Fatal("does not decrypt")
	}
	return cp[0]
}

// TestInitialEngineRoundTrip: the client adds a fake ACK, decoys and
// reserved bits; the server's normalizer turns the packet back into one a
// stock QUIC stack accepts, carrying the same CRYPTO stream.
func TestInitialEngineRoundTrip(t *testing.T) {
	p, err := CompileJSON([]byte(engineSpec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Class() != Engine {
		t.Fatalf("class %v", p.Class())
	}
	ch := testClientHello(300)
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		for seed := byte(0); seed < 32; seed++ {
			pkt := buildInitial(t, version, cryptoFrame(0, ch), 1252)
			got := append([]byte(nil), encodeOne(t, clientFlow(t, engineSpec, seed), pkt)...)
			if len(got) != len(pkt) {
				t.Fatalf("length %d, want %d", len(got), len(pkt))
			}
			if firstByte(t, version, got)&0x0c != 0x0c {
				t.Fatal("reserved bits not set")
			}
			fr := openInitial(t, version, got)
			if fr[0].kind != 0x02 {
				t.Fatalf("first frame %#x, want the fake ACK", fr[0].kind)
			}
			if largest, _, _ := readVarint(fr[0].data, 1); largest < fakeACKMin {
				t.Fatalf("fake ACK largest %d", largest)
			}
			var decoys, sawDecoySNI int
			for _, f := range fr {
				if f.kind == 0x06 && f.off >= decoyOffsetMin {
					decoys++
					if lo, hi, ok := sniRange(f.data); ok && string(f.data[lo:hi]) == "allowed.example" {
						sawDecoySNI++
					}
				}
			}
			if decoys != 2 || sawDecoySNI != 1 {
				t.Fatalf("%d decoys, %d decoy ClientHellos", decoys, sawDecoySNI)
			}
			if fr[len(fr)-1].kind != 0x06 || fr[len(fr)-1].off != 12288 {
				t.Fatal("the last decoy isn't last")
			}

			var s initialState
			norm := append([]byte(nil), got...)
			if !s.normalize(norm) {
				t.Fatal("normalizer changed nothing")
			}
			if len(norm) != len(got) {
				t.Fatal("normalizer changed the length")
			}
			if firstByte(t, version, norm)&0x0c != 0 {
				t.Fatal("reserved bits survived")
			}
			nf := openInitial(t, version, norm)
			for _, f := range nf {
				if f.kind == 0x02 || (f.kind == 0x06 && f.off >= decoyOffsetMin) {
					t.Fatalf("frame %#x at %d survived normalization", f.kind, f.off)
				}
			}
			if !bytes.Equal(stream(t, nf), ch) {
				t.Fatal("CRYPTO stream changed")
			}
			if s.normalize(norm) {
				t.Fatal("normalizing twice changed something")
			}
		}
	}
}

// The normalizer leaves real frames alone: an ACK of the server's own
// Initials and an ordinary CRYPTO frame.
func TestNormalizeLeavesRealInitials(t *testing.T) {
	ch := testClientHello(300)
	realACK := []byte{0x02, 0x01, 0x00, 0x00, 0x01}
	for name, pkt := range map[string][]byte{
		"plain":    buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252),
		"real ack": buildInitial(t, quicVersion1, append(append([]byte{}, realACK...), cryptoFrame(0, ch)...), 1252),
		"short":    {0x41, 1, 2, 3},
		"garbage":  bytes.Repeat([]byte{0xc0}, 1200),
	} {
		var s initialState
		cp := append([]byte(nil), pkt...)
		if s.normalize(cp) || !bytes.Equal(cp, pkt) {
			t.Errorf("%s: changed", name)
		}
	}
}

// A first Initial QUIC filled with CRYPTO data has no PADDING for the
// decoy ClientHello; the engine operations that fit still apply, or the
// packet goes out as QUIC wrote it, never with frames lost.
func TestInitialEngineFullPacket(t *testing.T) {
	// QUIC honoured the size hint, so the packet leaves room to grow.
	ch := testClientHello(1040)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 0)
	if len(pkt) > 1232-28 {
		t.Fatalf("test packet is %d bytes", len(pkt))
	}
	// An ACK and reserved bits fit the reserved growth, so they always
	// apply; the decoy-heavy spec never fits and goes out untouched.
	light := `{"shaping": 1, "initial": {"header": {"reserved_bits": 1}, "ack": {"largest": {"uniform": [65536, 100000]}},
		"crypto": {"pieces": 3}, "ping": 2}}`
	for _, tc := range []struct {
		spec      string
		rewritten bool
	}{{light, true}, {engineSpec, false}} {
		for seed := byte(0); seed < 16; seed++ {
			got := encodeOne(t, clientFlow(t, tc.spec, seed), pkt)
			if bytes.Equal(got, pkt) == tc.rewritten {
				t.Fatalf("seed %d: rewritten %v, want %v", seed, !bytes.Equal(got, pkt), tc.rewritten)
			}
			if !tc.rewritten {
				continue
			}
			if len(got) > len(pkt)+capInitialGrowth {
				t.Fatalf("grew %d bytes", len(got)-len(pkt))
			}
			var s initialState
			norm := append([]byte(nil), got...)
			if !s.normalize(norm) || !bytes.Equal(stream(t, openInitial(t, quicVersion1, norm)), ch) {
				t.Fatal("normalized CRYPTO stream changed")
			}
		}
	}
}

func FuzzNormalize(f *testing.F) {
	ch := testClientHello(300)
	f.Add([]byte{0x02, 0xc0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, cryptoFrame(0, ch))
	f.Add(cryptoFrame(9000, []byte("decoy")), cryptoFrame(0, ch))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		frames := append(append([]byte{}, a...), b...)
		if len(frames) > 1150 {
			return
		}
		pkt := buildInitial(t, quicVersion1, frames, 1252)
		var s initialState
		norm := append([]byte(nil), pkt...)
		if !s.normalize(norm) {
			if !bytes.Equal(norm, pkt) {
				t.Fatal("reported no change but changed the packet")
			}
			return
		}
		if len(norm) != len(pkt) {
			t.Fatal("length changed")
		}
		// The test parser caps frames; judge only packets it can read.
		if _, err := tryOpenInitial(quicVersion1, pkt); err != "" {
			return
		}
		end, first := helloEnd(openInitial(t, quicVersion1, pkt))
		for _, fr := range openInitial(t, quicVersion1, norm) {
			if fr.kind == 0x02 {
				if l, _, _ := readVarint(fr.data, 1); l >= fakeACKMin {
					t.Fatal("fake ACK survived")
				}
			}
			if fr.kind == 0x06 && fr.off >= decoyOffsetMin && first && fr.off >= end {
				t.Fatal("decoy survived")
			}
		}
		// Without the ClientHello's header, no CRYPTO frame is touched.
		if !first && !slices.EqualFunc(cryptoOffsets(openInitial(t, quicVersion1, pkt)), cryptoOffsets(openInitial(t, quicVersion1, norm)), func(a, b int) bool { return a == b }) {
			t.Fatal("CRYPTO frames stripped from a packet without the ClientHello's header")
		}
	})
}

// longHello is the start of a ClientHello whose header claims n bytes in all.
func longHello(n, carried int) []byte {
	b := make([]byte, carried)
	b[0], b[1], b[2], b[3] = 0x01, byte((n-4)>>16), byte((n-4)>>8), byte(n-4)
	return b
}

// A ClientHello over 8 KiB keeps every CRYPTO frame: those past 8192 in its
// first packet, and those in later packets, which lack its header.
func TestNormalizeLongClientHello(t *testing.T) {
	first := buildInitial(t, quicVersion1, append(cryptoFrame(0, longHello(10000, 600)), cryptoFrame(9000, bytes.Repeat([]byte{7}, 100))...), 1252)
	later := buildInitial(t, quicVersion1, cryptoFrame(9000, bytes.Repeat([]byte{7}, 900)), 1252)
	for name, pkt := range map[string][]byte{"first packet": first, "later packet": later} {
		var s initialState
		cp := append([]byte(nil), pkt...)
		if s.normalize(cp) || !bytes.Equal(cp, pkt) {
			t.Errorf("%s: a real ClientHello frame was stripped", name)
		}
	}
	// Past the ClientHello's end, a frame is a decoy again.
	decoyed := buildInitial(t, quicVersion1, append(cryptoFrame(0, longHello(10000, 600)), cryptoFrame(10000, []byte{0, 0})...), 1252)
	var s initialState
	if !s.normalize(decoyed) || slices.Contains(cryptoOffsets(openInitial(t, quicVersion1, decoyed)), 10000) {
		t.Error("decoy past the ClientHello's end survived")
	}
}

// The client puts a decoy past a long ClientHello's end, where the
// normalizer looks, leaves it out when it no longer fits the crypto stream,
// and adds none to a packet without the ClientHello's header.
func TestInitialDecoyPlacement(t *testing.T) {
	spec := `{"shaping": 1, "initial": {"decoy": [{"offset": 9000, "size": 4}]}}`
	decoyAt := func(pkt []byte) []int {
		var offs []int
		for _, o := range cryptoOffsets(openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt))) {
			if o >= decoyOffsetMin {
				offs = append(offs, o)
			}
		}
		return offs
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want []int
	}{
		{"short ClientHello", buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(300)), 1252), []int{9000}},
		{"long ClientHello", buildInitial(t, quicVersion1, cryptoFrame(0, longHello(10000, 600)), 1252), []int{10000}},
		{"no room left", buildInitial(t, quicVersion1, cryptoFrame(0, longHello(16381, 600)), 1252), nil},
		{"later packet", buildInitial(t, quicVersion1, cryptoFrame(600, make([]byte, 600)), 1252), nil},
	} {
		if got := decoyAt(tc.pkt); !slices.Equal(got, tc.want) {
			t.Errorf("%s: decoys at %v, want %v", tc.name, got, tc.want)
		}
	}
}

// tightInitial returns an unpadded Initial that leaves the rewrite between
// lo and hi bytes of growth below 1232.
func tightInitial(t *testing.T, lo, hi int) ([]byte, []byte) {
	t.Helper()
	for extra := 900; extra < 1200; extra++ {
		ch := testClientHello(extra)
		pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 0)
		if r := capPaddedNoDF - len(pkt); r >= lo && r <= hi {
			return pkt, ch
		}
	}
	t.Fatal("no fixture in range")
	return nil, nil
}

// When the full plan needs more room than the packet has, an engine spec
// still applies its engine operations with QUIC's own CRYPTO frames and no
// PINGs; a client_only spec sends the packet as QUIC wrote it.
func TestInitialEngineFallback(t *testing.T) {
	pkt, ch := tightInitial(t, 26, 30)
	engine := `{"shaping": 1, "initial": {"decoy": [{"offset": 9000, "size": 20}], "crypto": {"pieces": 3}, "ping": 2}}`
	// Reversing QUIC's two frames would show a fallback; there must be none.
	clientOnly := `{"shaping": 1, "initial": {"crypto": {"pieces": 7, "order": "reverse"}}}`
	_, ch2 := tightInitial(t, 12, 16)
	two := buildInitial(t, quicVersion1, append(cryptoFrame(0, ch2[:500]), cryptoFrame(500, ch2[500:])...), 0)
	if capPaddedNoDF-len(two) >= 5*3 {
		t.Fatalf("two-frame fixture is %d bytes, leaving room for 5 more pieces", len(two))
	}
	for seed := byte(0); seed < 8; seed++ {
		got := encodeOne(t, clientFlow(t, engine, seed), pkt)
		fr := openInitial(t, quicVersion1, got)
		if offs := cryptoOffsets(fr); !slices.Equal(offs, []int{9000, 0}) {
			t.Fatalf("seed %d: CRYPTO frames at %v, want the decoy and QUIC's one frame", seed, offs)
		}
		if n := countKind(fr, 0x01); n != 0 {
			t.Fatalf("seed %d: %d PINGs in the fallback plan", seed, n)
		}
		if !bytes.Equal(stream(t, fr[len(fr)-1:]), ch) {
			t.Fatalf("seed %d: CRYPTO stream changed", seed)
		}
		if got := encodeOne(t, clientFlow(t, clientOnly, seed), two); !bytes.Equal(got, two) {
			t.Fatalf("seed %d: client_only spec rewritten without its cuts", seed)
		}
	}
}

// An Initial longer than the scratch buffers is left alone, not read past
// their end: a server may read into a buffer larger than any datagram.
func TestInitialOversized(t *testing.T) {
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(2100)), 0)
	if len(pkt) <= capWire {
		t.Fatalf("fixture is %d bytes", len(pkt))
	}
	if _, ok := parseInitialHeader(pkt); ok {
		t.Fatal("parsed an Initial longer than capWire")
	}
	var s initialState
	cp := append([]byte(nil), pkt...)
	if s.normalize(cp) || !bytes.Equal(cp, pkt) {
		t.Fatal("normalized an oversized Initial")
	}
}

func TestInitialEngineExplain(t *testing.T) {
	p, err := CompileJSON([]byte(engineSpec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reserved bits 3", "fake ACK of uniform", "decoy CRYPTO at uniform", "-byte ClientHello, first)", "(zero, last)"} {
		if !strings.Contains(p.Explain(), want) {
			t.Errorf("Explain lacks %q:\n%s", want, p.Explain())
		}
	}
}

// The engine fallback is for a valid plan that doesn't fit; a plan that
// fails for too few cut positions leaves the packet alone.
func TestInitialFallbackOnlyForRoom(t *testing.T) {
	spec := `{"shaping": 1, "initial": {"crypto": {"pieces": 6}, "decoy": [{"offset": 9000, "size": 4}]}}`
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, []byte{0x01, 0, 0, 0}), 1252)
	for seed := byte(0); seed < 8; seed++ {
		if got := encodeOne(t, clientFlow(t, spec, seed), pkt); !bytes.Equal(got, pkt) {
			t.Fatalf("seed %d: a 4-byte ClientHello can't take 6 pieces, but the packet was rewritten", seed)
		}
	}
}

// Decoys never overlap: a later one landing on an earlier one moves past it.
func TestInitialDecoysDontOverlap(t *testing.T) {
	spec := `{"shaping": 1, "initial": {"decoy": [{"offset": 9000, "size": 64}, {"offset": 9010, "size": 8}]}}`
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(300)), 1252)
	fr := openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt))
	if offs := cryptoOffsets(fr); !slices.Equal(offs, []int{9000, 9064, 0}) {
		t.Fatalf("CRYPTO frames at %v, want 9000, 9064 and the ClientHello", offs)
	}
	if overlapping(fr) {
		t.Fatal("overlapping CRYPTO frames")
	}
}

// The decoy ClientHello parses as a QUIC TLS 1.3 one carrying its SNI.
func TestDecoyHelloShape(t *testing.T) {
	h := decoyHello("allowed.example")
	if lo, hi, ok := sniRange(h); !ok || string(h[lo:hi]) != "allowed.example" {
		t.Fatal("SNI not found")
	}
	if int(h[1])<<16|int(h[2])<<8|int(h[3]) != len(h)-4 {
		t.Fatal("handshake length wrong")
	}
	for _, ext := range [][]byte{{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}, {0x00, 0x39, 0x00, 0x00}} {
		if !bytes.Contains(h, ext) {
			t.Errorf("missing extension % x", ext[:2])
		}
	}
}

// Engine Initial specs leave the Initial readable, so they get the v1 note.
func TestInitialEngineV1Note(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"header": {"reserved_bits": 1}}, "transport": {"quic": {"versions": ["v1", "v2"]}}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(p.Notes(), func(n string) bool { return strings.Contains(n, "starts with v1") }) {
		t.Fatalf("no v1 note: %q", p.Notes())
	}
}

// The engine fallback keeps the engine operations the full plan drew: here
// the decoy's per-packet size is the one the full plan picked.
func TestInitialFallbackKeepsDraws(t *testing.T) {
	pkt, ch := tightInitial(t, 26, 30)
	spec := `{"shaping": 1, "initial": {"decoy": [{"offset": 9000, "size": {"uniform": [1, 20]}}], "crypto": {"pieces": 3}, "ping": 2}}`
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for seed := byte(0); seed < 32; seed++ {
		var k [32]byte
		k[0] = seed
		var full initialState
		items, ok := full.plan(p.init, []iframe{{kind: 0x06, data: ch}}, newPRNG(k), 7, true)
		if !ok {
			t.Fatal("full plan failed")
		}
		want := -1
		for _, it := range items {
			if it.kind == 0x06 && it.off >= decoyOffsetMin {
				want = len(it.data)
			}
		}
		var s initialState
		cp := append([]byte(nil), pkt...)
		n, ok := s.rewrite(p.init, quicVersion1, cp, newPRNG(k), 7)
		if !ok {
			continue // the decoy alone didn't fit
		}
		got := -1
		for _, fr := range openInitial(t, quicVersion1, s.out[:n]) {
			if fr.kind == 0x06 && fr.off >= decoyOffsetMin {
				got = len(fr.data)
			}
		}
		if countKind(openInitial(t, quicVersion1, s.out[:n]), 0x01) == 0 && got != want {
			t.Fatalf("seed %d: fallback decoy is %d bytes, the full plan drew %d", seed, got, want)
		}
	}
}

// openPlain decrypts a client Initial and returns its plaintext payload.
func openPlain(t testing.TB, version uint32, d []byte) []byte {
	t.Helper()
	h, ok := parseInitialHeader(d)
	if !ok {
		t.Fatal("unparseable Initial")
	}
	k, _ := newInitialKeys(version, testDCID)
	cp := append([]byte(nil), d...)
	pt, _, ok := k.open(cp, h, make([]byte, capWire))
	if !ok {
		t.Fatal("Initial does not decrypt")
	}
	return append([]byte(nil), pt...)
}

// wireFrame is one frame of a plaintext payload as it sits on the wire.
type wireFrame struct {
	pad    int // PADDING bytes before it
	kind   byte
	ow, lw int // CRYPTO: Offset and Length varint widths
	off    int
	data   []byte
}

// layout walks a plaintext payload and returns its frames with the PADDING
// before each, plus the trailing PADDING. It knows the frame kinds the
// tests build: PING, ACK without ECN, and CRYPTO.
func layout(t testing.TB, pt []byte) ([]wireFrame, int) {
	t.Helper()
	var out []wireFrame
	pad := 0
	for i := 0; i < len(pt); {
		if pt[i] == 0 {
			pad++
			i++
			continue
		}
		f := wireFrame{pad: pad, kind: pt[i]}
		pad = 0
		start := i
		i++
		switch f.kind {
		case 0x01:
		case 0x02:
			cnt, ok := ackRangeCount(pt, i)
			if !ok {
				t.Fatal("bad ACK")
			}
			if i, ok = skipVarints(pt, i, 4+2*int(cnt)); !ok {
				t.Fatal("bad ACK")
			}
		case 0x06:
			off, m, ok := readVarint(pt, i)
			if !ok {
				t.Fatal("bad CRYPTO offset")
			}
			f.off, f.ow = int(off), m
			i += m
			l, m, ok := readVarint(pt, i)
			if !ok || int(l) > len(pt)-i-m {
				t.Fatal("bad CRYPTO length")
			}
			f.lw = m
			i += m
			f.data = pt[i : i+int(l)]
			i += int(l)
		default:
			t.Fatalf("unexpected frame %#x at %d", f.kind, start)
		}
		out = append(out, f)
	}
	return out, pad
}

func TestInitialPaddingLayout(t *testing.T) {
	const spec = `{"shaping": 1, "initial": {"crypto": {"pieces": 3}, "padding": {"lead": {"uniform": [100, 200]}, "between": {"uniform": [5, 40]}}}}`
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Class() != ClientOnly {
		t.Fatalf("class %v: placing PADDING must stay client_only", p.Class())
	}
	ch := testClientHello(300)
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		for seed := byte(0); seed < 32; seed++ {
			pkt := buildInitial(t, version, cryptoFrame(0, ch), 1252)
			got := encodeOne(t, clientFlow(t, spec, seed), pkt)
			if len(got) != len(pkt) {
				t.Fatalf("length %d, want %d", len(got), len(pkt))
			}
			frames, _ := layout(t, openPlain(t, version, got))
			if len(frames) != 3 {
				t.Fatalf("%d frames, want 3", len(frames))
			}
			if lead := frames[0].pad; lead < 100 || lead > 200 {
				t.Fatalf("seed %d: %d PADDING bytes first, want 100–200", seed, lead)
			}
			for _, f := range frames[1:] {
				if f.pad < 5 || f.pad > 40 {
					t.Fatalf("seed %d: %d PADDING bytes between frames, want 5–40", seed, f.pad)
				}
			}
			if !bytes.Equal(stream(t, openInitial(t, version, got)), ch) {
				t.Fatal("CRYPTO stream changed")
			}
		}
	}
}

// A PADDING draw bigger than the room is trimmed to it, never stopping the
// rewrite.
func TestInitialPaddingTooBig(t *testing.T) {
	const spec = `{"shaping": 1, "initial": {"padding": {"lead": 1024}}}`
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	// A draw bigger than the room is trimmed to it, all of it before the
	// first frame. This packet is past 1232 bytes, so the room is only the
	// packet's own PADDING.
	got := encodeOne(t, clientFlow(t, spec, 1), pkt)
	frames, trailing := layout(t, openPlain(t, quicVersion1, got))
	if len(got) != len(pkt) || trailing != 0 || frames[0].pad == 0 {
		t.Fatalf("%d bytes (sent %d), lead %d, trailing %d: want the lead trimmed to fill the packet", len(got), len(pkt), frames[0].pad, trailing)
	}
	if !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
		t.Fatal("CRYPTO stream changed")
	}
	// A packet QUIC filled with CRYPTO data has no PADDING of its own: the
	// lead then spends the whole 32-byte reserve.
	full := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 0)
	got = encodeOne(t, clientFlow(t, spec, 1), full)
	if frames, trailing := layout(t, openPlain(t, quicVersion1, got)); frames[0].pad != capInitialGrowth || trailing != 0 || len(got) != len(full)+capInitialGrowth {
		t.Fatalf("lead %d, trailing %d, %d bytes from %d: want the %d-byte reserve placed first", frames[0].pad, trailing, len(got), len(full), capInitialGrowth)
	}
	// The same spec fits a packet with more PADDING than it places.
	const small = `{"shaping": 1, "initial": {"padding": {"lead": 400}}}`
	got = encodeOne(t, clientFlow(t, small, 1), pkt)
	if frames, _ := layout(t, openPlain(t, quicVersion1, got)); frames[0].pad != 400 {
		t.Fatalf("%d PADDING bytes first, want 400", frames[0].pad)
	}
}

// QUIC may cut a ClientHello into more CRYPTO frames than the growth bound
// counts, with no PADDING left (quic-go scrambles by default): widths then
// go to the earliest frames while the room lasts, and the rewrite still
// happens.
func TestInitialVarintWidthsManyFrames(t *testing.T) {
	const spec = `{"shaping": 1, "initial": {"crypto": {"offset_width": 8, "length_width": 8}}}`
	ch := testClientHello(1000)
	var frames []byte
	for off := 0; off < len(ch); off += 125 {
		frames = append(frames, cryptoFrame(off, ch[off:min(off+125, len(ch))])...)
	}
	pkt := buildInitial(t, quicVersion1, frames, 0)
	got := encodeOne(t, clientFlow(t, spec, 1), pkt)
	if bytes.Equal(got, pkt) {
		t.Fatal("a packet with no PADDING and 9 CRYPTO frames went out unrewritten")
	}
	wf, _ := layout(t, openPlain(t, quicVersion1, got))
	last := wf[len(wf)-1]
	if len(wf) < 8 || wf[0].ow != 8 || wf[0].lw != 8 || last.ow == 8 || last.lw == 8 {
		t.Fatalf("%d frames, first %d/%d, last %d/%d: want the first widened and the last minimal", len(wf), wf[0].ow, wf[0].lw, last.ow, last.lw)
	}
	if !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
		t.Fatal("CRYPTO stream changed")
	}
}

func TestInitialVarintWidths(t *testing.T) {
	const spec = `{"shaping": 1, "initial": {"crypto": {"pieces": 2, "offset_width": 8, "length_width": {"uniform": [3, 4]}}}}`
	p, err := CompileJSON([]byte(spec), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Class() != ClientOnly {
		t.Fatalf("class %v: wide varints must stay client_only", p.Class())
	}
	ch := testClientHello(300)
	for seed := byte(0); seed < 16; seed++ {
		pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
		got := encodeOne(t, clientFlow(t, spec, seed), pkt)
		frames, _ := layout(t, openPlain(t, quicVersion1, got))
		for _, f := range frames {
			if f.kind == 0x06 && (f.ow != 8 || f.lw != 4) {
				t.Fatalf("CRYPTO varints of %d and %d bytes, want 8 and 4 (3 rounds up)", f.ow, f.lw)
			}
		}
		if !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
			t.Fatal("CRYPTO stream changed")
		}
	}
	// A width narrower than the value needs is widened: a 300-byte length
	// takes 2 bytes even when 1 is drawn.
	const narrow = `{"shaping": 1, "initial": {"crypto": {"length_width": 1}}}`
	got := encodeOne(t, clientFlow(t, narrow, 1), buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
	if frames, _ := layout(t, openPlain(t, quicVersion1, got)); frames[0].lw != 2 {
		t.Fatalf("length varint of %d bytes, want 2", frames[0].lw)
	}
}

func TestInitialLayoutCompile(t *testing.T) {
	for name, js := range map[string]string{
		"width 0":        `{"crypto": {"offset_width": 0}}`,
		"width 9":        `{"crypto": {"length_width": 9}}`,
		"padding 1025":   `{"padding": {"lead": 1025}}`,
		"negative gap":   `{"padding": {"between": {"uniform": [-1, 4]}}}`,
		"empty padding":  `{"padding": {}}`,
		"wide past grow": `{"crypto": {"pieces": 4, "offset_width": 8, "length_width": 8}}`,
	} {
		if _, err := CompileJSON([]byte(`{"shaping": 1, "initial": `+js+`}`), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	// Widths alone are an operation; so is padding alone.
	for _, js := range []string{`{"crypto": {"offset_width": 2}}`, `{"padding": {"between": 8}}`} {
		if _, err := CompileJSON([]byte(`{"shaping": 1, "initial": `+js+`}`), CompileOptions{}); err != nil {
			t.Errorf("%s: %v", js, err)
		}
	}
	// Widths reserve the whole cap: QUIC may cut the ClientHello into more
	// CRYPTO frames than the bound counts, and each one widens.
	p, err := CompileJSON([]byte(`{"shaping": 1, "initial": {"crypto": {"pieces": 2, "offset_width": 2, "length_width": 2}}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if g := p.initialGrowth(); g != capInitialGrowth {
		t.Fatalf("growth %d, want %d", g, capInitialGrowth)
	}
	// Placed PADDING reserves the whole cap, since a first Initial full of
	// CRYPTO data has no PADDING of its own; its draws are trimmed to fit.
	q, _ := CompileJSON([]byte(`{"shaping": 1, "initial": {"padding": {"lead": 1000}}}`), CompileOptions{})
	if g := q.initialGrowth(); g != capInitialGrowth {
		t.Fatalf("padding alone reserves %d bytes, want %d", g, capInitialGrowth)
	}
}

func TestInitialLayoutExplain(t *testing.T) {
	p, _ := CompileJSON([]byte(`{"shaping": 1, "initial": {"crypto": {"offset_width": 2, "length_width": 4}, "padding": {"lead": 64, "between": {"uniform": [0, 8]}}}}`), CompileOptions{})
	e := p.Explain()
	for _, want := range []string{"CRYPTO offsets as 2-byte varints", "CRYPTO lengths as 4-byte varints", "64 PADDING bytes first", "PADDING bytes between frames"} {
		if !strings.Contains(e, want) {
			t.Errorf("Explain lacks %q:\n%s", want, e)
		}
	}
}

// Placed PADDING in front of an engine spec's frames: the normalizer still
// strips the fake ACK and decoy and keeps the stream.
func TestInitialPaddingWithEngine(t *testing.T) {
	const spec = `{"shaping": 1, "initial": {"padding": {"lead": 64, "between": 10}, "ack": {"largest": 70000}, "decoy": [{"offset": 9000, "size": 8}]}}`
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	got := append([]byte(nil), encodeOne(t, clientFlow(t, spec, 3), pkt)...)
	frames, _ := layout(t, openPlain(t, quicVersion1, got))
	if frames[0].pad != 64 || frames[0].kind != 0x02 {
		t.Fatalf("first frame %#x after %d PADDING bytes, want the ACK after 64", frames[0].kind, frames[0].pad)
	}
	var s initialState
	if !s.normalize(got) {
		t.Fatal("normalizer changed nothing")
	}
	for _, f := range openInitial(t, quicVersion1, got) {
		if f.kind == 0x02 || (f.kind == 0x06 && f.off >= decoyOffsetMin) {
			t.Fatalf("frame %#x at %d survived normalization", f.kind, f.off)
		}
	}
	if !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
		t.Fatal("CRYPTO stream changed")
	}
}
