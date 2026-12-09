package glamour

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

const tailKey = `"key":{"kdf":"hkdf-sha256","info":"tail"},`

func templateSpec(size, fields string) string {
	return `{"shaping":1,` + tailKey + `"prelude":[{"when":"flow_start",` + size + `"content":{"template":[` + fields + `]}}]}`
}

// A QUIC long header written as a template: a masked first byte, a fixed
// version, a connection ID of 12 random bytes, a varint Length of the rest
// and a choice of payload preambles, ending where the choice does.
const quicLike = `{"name":"first","bytes":1,"kind":"const","value":192,"mask":240},
	{"name":"version","bytes":4,"kind":"const","value":1},
	{"name":"dcid_len","bytes":1,"kind":"const","value":12},
	{"name":"dcid","bytes":12,"kind":"random"},
	{"name":"len","bytes":2,"kind":"length","of":"rest","varint":true},
	{"name":"t","bytes":8,"kind":"tag"},
	{"name":"pre","kind":"choice","options":["0xaa","0xbbbb","0xcccccc"]},
	{"name":"sep","kind":"hex","hex":"0x00ff"},
	{"name":"pad","bytes":3,"kind":"random"},
	{"name":"end","bytes":2,"kind":"const","value":4660}`

// The template elements of levelFormatTail compile, put a spec at that
// level, and write what they say.
func TestTemplateTail(t *testing.T) {
	spec := templateSpec("", quicLike)
	p := compileSpec(t, spec)
	if p.Level() != levelFormatTail {
		t.Fatalf("level %d, want %d", p.Level(), levelFormatTail)
	}
	pr := p.preludes[0]
	l := pr.tmpl
	if l.hdrLen != 1+4+1+12+2+8 || l.tailMin != 1+2+3+2 || l.tailMax != 3+2+3+2 || !pr.trim {
		t.Fatalf("prefix %d, tail %d–%d, trim %v", l.hdrLen, l.tailMin, l.tailMax, pr.trim)
	}
	lens := map[int]bool{}
	for seed := byte(0); seed < 32; seed++ {
		f := keyedFlow(t, spec, seed)
		buf := make([]byte, capWire)
		n := pr.generate(buf, f, nil, 0)
		d := buf[:n]
		lens[n] = true
		if d[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(d[1:]) != 1 || d[5] != 12 {
			t.Fatalf("header %x", d[:6])
		}
		// The Length: two bytes, top bits 01, the bytes after it.
		if v := binary.BigEndian.Uint16(d[18:]); v>>14 != 1 || int(v&0x3fff) != n-20 {
			t.Fatalf("length %#04x in %d bytes", v, n)
		}
		pre := n - l.hdrLen - 7
		if !bytes.Equal(d[l.hdrLen:l.hdrLen+pre], bytes.Repeat([]byte{[]byte{0xaa, 0xbb, 0xcc}[pre-1]}, pre)) {
			t.Fatalf("preamble %x", d[l.hdrLen:])
		}
		if !bytes.Equal(d[l.hdrLen+pre:l.hdrLen+pre+2], []byte{0, 0xff}) || binary.BigEndian.Uint16(d[n-2:]) != 4660 {
			t.Fatalf("tail %x", d[l.hdrLen:])
		}
		if !l.matches(d) || !pr.matchTemplate(d, f.k) {
			t.Fatalf("%x doesn't match its own template", d)
		}
		d[n-1] ^= 1
		if l.matches(d) || pr.matchTemplate(d, f.k) {
			t.Fatal("a changed tail still matches")
		}
		// Signed again, so only the tail is wrong: the server still
		// doesn't take it for this template.
		writeTag(d, &l.fields[l.tagField], f.k)
		if pr.matchTemplate(d, f.k) {
			t.Fatal("a re-signed datagram with a wrong tail matches")
		}
	}
	if len(lens) != 3 {
		t.Fatalf("lengths %v, want one per option", lens)
	}
	// With a size, the datagram has that size, random past the tail.
	sized := compileSpec(t, templateSpec(`"size":100,`, quicLike)).preludes[0]
	if sized.trim {
		t.Fatal("a sized template trims")
	}
}

// What a template may hold, and the errors for what it may not.
func TestTemplateTailErrors(t *testing.T) {
	for fields, want := range map[string]string{
		`{"name":"a","bytes":1,"kind":"const","value":3,"mask":1}`:                                                                    "cover value",
		`{"name":"a","bytes":1,"kind":"const","value":0,"mask":256}`:                                                                  "fit 8 bits",
		`{"name":"a","bytes":2,"le":true,"kind":"const","value":0,"mask":1}`:                                                          "big-endian",
		`{"name":"a","bytes":3,"kind":"length","of":"rest","varint":true}`:                                                            "1, 2, 4 or 8",
		`{"name":"a","bits":4,"kind":"random"},{"name":"h","kind":"hex","hex":"0x01"}`:                                                "byte boundary",
		`{"name":"h","kind":"hex","hex":"0x0"}`:                                                                                       "bytes of hex",
		`{"name":"h","bytes":1,"kind":"hex","hex":"0x01"}`:                                                                            "takes no bytes or bits",
		`{"name":"c","kind":"choice","options":[]}`:                                                                                   "1–16 options",
		`{"name":"c","kind":"choice","options":["0x"]}`:                                                                               "1–255 bytes",
		`{"name":"c","kind":"choice","options":["0x01"]},{"name":"t","bytes":8,"kind":"tag"}`:                                         "can't follow a choice",
		`{"name":"c","kind":"choice","options":["0x01"]},{"name":"l","bytes":2,"kind":"length","of":"datagram"}`:                      "can't follow a choice",
		`{"name":"c","kind":"choice","options":["0x01"]},{"name":"r","bits":4,"kind":"random"},{"name":"s","bits":4,"kind":"random"}`: "whole bytes",
		`{"name":"r","bytes":256,"kind":"random"}`:                                                                                    "bytes must be 1–255",
		`{"name":"x","bytes":9,"kind":"const","value":0}`:                                                                             "bytes must be 1–8",
	} {
		_, err := CompileJSON([]byte(templateSpec(`"size":400,`, fields)), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", fields, err, want)
		}
	}
	// A size too small for the longest tail.
	_, err := CompileJSON([]byte(templateSpec(`"size":2,`, `{"name":"c","kind":"choice","options":["0x01","0x020304"]}`)), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "size: must be 3") {
		t.Errorf("small size: %v", err)
	}
	// An inner framing header takes none of it; the outermost one does
	// (glamour_v1.7, framing_tail_test.go).
	for _, f := range []string{
		`{"name":"a","bytes":1,"kind":"const","value":0,"mask":1}`,
		`{"name":"a","bytes":2,"kind":"length","of":"rest"}`,
		`{"name":"h","kind":"hex","hex":"0x01"}`,
		`{"name":"r","bytes":12,"kind":"random"}`,
		`{"name":"c","kind":"choice","options":["0x01","0x0203"]}`,
	} {
		js := `{"shaping":1,"framing":{"stages":[{"header":[` + f + `]},{"header":[{"name":"m","bytes":1,"kind":"const","value":7}]}]}}`
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "outermost header") {
			t.Errorf("an inner framing header took %s: %v", f, err)
		}
	}
}

// Templates without the new elements keep their bytes per seed: the same
// random fill and no new PRNG draw, at the same level.
func TestTemplateWithoutTailUnchanged(t *testing.T) {
	spec := templateSpec(`"size":40,`, `{"name":"a","bytes":2,"kind":"const","value":7},{"name":"l","bytes":2,"kind":"length","of":"datagram"},{"name":"t","bytes":8,"kind":"tag"}`)
	p := compileSpec(t, spec)
	if p.Level() != 1 {
		t.Fatalf("level %d", p.Level())
	}
	f := keyedFlow(t, spec, 9)
	buf := make([]byte, capWire)
	n := p.preludes[0].generate(buf, f, nil, 0)
	g := keyedFlow(t, spec, 9)
	var want [40]byte
	g.rng.fill(want[:])
	if n != 40 || !bytes.Equal(buf[12:40], want[12:]) || f.rng.Uint64() != g.rng.Uint64() {
		t.Fatal("a template without a tail drew differently")
	}
}

// FuzzTemplateRoundTrip: any template that compiles writes datagrams that
// parse under it, whose fixed bits are what the inject check says, and that
// a tagged one's server recognises.
func FuzzTemplateRoundTrip(f *testing.F) {
	f.Add(templateSpec("", quicLike))
	f.Add(templateSpec(`"size":64,`, `{"name":"a","bits":3,"kind":"const","value":5},{"name":"b","bits":5,"kind":"random"},{"name":"c","kind":"choice","options":["0x01","0x0203"]},{"name":"d","bytes":1,"kind":"const","value":6,"mask":7}`))
	f.Add(templateSpec("", `{"name":"h","kind":"hex","hex":"0xdeadbeef"},{"name":"l","bytes":1,"kind":"length","of":"rest","adjust":-1,"varint":true},{"name":"r","bytes":40,"kind":"random"}`))
	f.Fuzz(func(t *testing.T, spec string) {
		p, err := CompileJSON([]byte(spec), CompileOptions{})
		if err != nil || len(p.preludes) == 0 {
			return
		}
		k, _ := p.deriveKeys(testKey)
		for _, pr := range p.preludes {
			if pr.content != cTemplate {
				continue
			}
			for seed := byte(0); seed < 4; seed++ {
				var s [32]byte
				s[0] = seed
				fl, err := p.newFlow(Env{Role: RoleClient, Seed: &s, Key: testKey}, clock{}, false)
				if err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, capWire)
				// A next datagram of any length, for match_next sizes.
				n := pr.generate(buf, fl, make([]byte, int(seed)*37%300), 0)
				if n == 0 {
					continue
				}
				d := buf[:n]
				if len(pr.edits) == 0 && !pr.tmpl.matches(d) {
					t.Fatalf("%x doesn't parse under its template", d)
				}
				if pr.tagged() && len(pr.edits) == 0 && !pr.matchTemplate(d, k) {
					t.Fatalf("the server doesn't recognise %x", d)
				}
				ones, zeros := pr.fixedBits(n)
				for i := range n {
					if d[i]&ones[i] != ones[i] || ^d[i]&zeros[i] != zeros[i] {
						t.Fatalf("byte %d = %#02x, fixedBits says ones %#02x zeros %#02x", i, d[i], ones[i], zeros[i])
					}
				}
			}
		}
	})
}

// A match_next size shorter than the longest tail falls back to
// size_fallback rather than cutting the tail short (or writing past it).
func TestTemplateTailMatchNext(t *testing.T) {
	spec := templateSpec(`"size":"match_next","size_fallback":60,`, `{"name":"a","bytes":2,"kind":"const","value":1},{"name":"t","bytes":8,"kind":"tag"},
		{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]},{"name":"r","bytes":10,"kind":"random"},{"name":"h","kind":"hex","hex":"0x00"}`)
	p := compileSpec(t, spec)
	pr := p.preludes[0]
	k, _ := p.deriveKeys(testKey)
	for next := 0; next < 40; next++ {
		f := keyedFlow(t, spec, byte(next))
		buf := make([]byte, capWire)
		n := pr.generate(buf, f, make([]byte, next), 0)
		want := next
		if next < pr.tmpl.hdrLen+pr.tmpl.tailMax {
			want = 60
		}
		if n != want || !pr.matchTemplate(buf[:n], k) {
			t.Fatalf("next %d: %d bytes, want %d, matches %v", next, n, want, pr.matchTemplate(buf[:n], k))
		}
	}
}

// A varint length holds two bits fewer than its width.
func TestTemplateVarintWidth(t *testing.T) {
	f := `{"name":"l","bytes":1,"kind":"length","of":"datagram","varint":true}`
	if _, err := CompileJSON([]byte(templateSpec(`"size":63,`, f)), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err := CompileJSON([]byte(templateSpec(`"size":64,`, f)), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "can't hold") {
		t.Fatalf("got %v", err)
	}
	// A length of the rest counts the bytes after it: a leading one-byte
	// varint in 64 bytes holds 63.
	rest := `{"name":"l","bytes":1,"kind":"length","of":"rest","varint":true}`
	if _, err := CompileJSON([]byte(templateSpec(`"size":64,`, rest)), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
	// A negative adjust that would wrap on the shortest datagram.
	neg := `{"name":"l","bytes":2,"kind":"length","of":"rest","adjust":-60}`
	if _, err := CompileJSON([]byte(templateSpec(`"size":{"uniform":[40,100]},`, neg)), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "can't hold") {
		t.Fatalf("negative rest: %v", err)
	}
}

// A bit field's length of the rest counts from the next byte boundary, not
// the byte the field sits in.
func TestTemplateRestFromBitField(t *testing.T) {
	spec := templateSpec(`"size":3,`, `{"name":"l","bits":4,"kind":"length","of":"rest"},{"name":"r","bits":4,"kind":"random"}`)
	p := compileSpec(t, spec)
	f := keyedFlow(t, spec, 1)
	buf := make([]byte, capWire)
	n := p.preludes[0].generate(buf, f, nil, 0)
	if n != 3 || buf[0]>>4 != 2 {
		t.Fatalf("%d bytes, length %d, want 2", n, buf[0]>>4)
	}
}

// A template with no size ends where it does, so the server doesn't take a
// longer datagram, such as another rule's that shares its prefix and tag,
// for it; one with a size takes what follows the tail as padding.
func TestTemplateNaturalEnd(t *testing.T) {
	short := `{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]}`
	long := `{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]},{"name":"h","kind":"hex","hex":"0xcc"}`
	spec := `{"shaping":1,` + tailKey + `"prelude":[{"when":"flow_start","content":{"template":[` + short + `]}},{"when":"flow_start","content":{"template":[` + long + `]}}]}`
	p := compileSpec(t, spec)
	k, _ := p.deriveKeys(testKey)
	f := keyedFlow(t, spec, 3)
	buf := make([]byte, capWire)
	n := p.preludes[1].generate(buf, f, nil, 0)
	d := buf[:n]
	if !p.preludes[1].matchTemplate(d, k) || p.preludes[0].matchTemplate(d, k) {
		t.Fatalf("the long rule's %x: its own %v, the short one's %v", d, p.preludes[1].matchTemplate(d, k), p.preludes[0].matchTemplate(d, k))
	}
	padded := compileSpec(t, templateSpec(`"size":40,`, short)).preludes[0]
	g := keyedFlow(t, templateSpec(`"size":40,`, short), 3)
	m := padded.generate(buf, g, nil, 0)
	kk, _ := compileSpec(t, templateSpec(`"size":40,`, short)).deriveKeys(testKey)
	if m != 40 || !padded.matchTemplate(buf[:m], kk) {
		t.Fatal("a sized template's padding broke its match")
	}
}

// The server's match of a tagged template is cheap on any input. A
// choice's options are prefix-free, so a tail parses one way; options that
// overlap, which would let a run of bytes be read many ways, don't compile.
// And the tag is checked before the tail.
func TestTemplateMatchBounded(t *testing.T) {
	_, err := CompileJSON([]byte(templateSpec(`"size":40,`, `{"name":"c","kind":"choice","options":["0xaa","0xaaaa"]}`)), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "none may begin another") {
		t.Fatalf("overlapping options: %v", err)
	}
	if _, err := CompileJSON([]byte(templateSpec(`"size":40,`, `{"name":"c","kind":"choice","options":["0xaa","0xaa"]}`)), CompileOptions{}); err == nil {
		t.Fatal("a repeated option compiled")
	}
	var fields []string
	fields = append(fields, `{"name":"t","bytes":8,"kind":"tag"}`)
	for i := range 30 {
		fields = append(fields, fmt.Sprintf(`{"name":"c%d","kind":"choice","options":["0xaa01","0xaaaa02","0xaaaaaa03","0xaaaaaaaa04"]}`, i))
	}
	p := compileSpec(t, templateSpec(`"size":200,`, strings.Join(fields, ",")))
	pr := p.preludes[0]
	k, _ := p.deriveKeys(testKey)
	d := bytes.Repeat([]byte{0xaa}, capWire)
	for range 10 {
		if pr.matchTemplate(d, k) || pr.tmpl.matches(d) {
			t.Fatal("matched")
		}
	}
	// The tail's scan itself, on a capWire datagram that parses up to its
	// last field: what a replayed, validly tagged datagram costs.
	near := make([]byte, 8, capWire)
	for range 30 {
		near = append(near, 0xaa, 0xaa, 0xaa, 0xaa, 0x04)
	}
	near[len(near)-1] = 0x05
	near = near[:capWire]
	start := time.Now()
	for range 1000 {
		if pr.tmpl.tailMatches(near, pr.tmpl.hdrLen) {
			t.Fatal("matched")
		}
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("1000 tail scans took %v", el)
	}
	// A real reading still parses.
	var real []byte
	real = append(real, make([]byte, 8)...)
	for range 30 {
		real = append(real, 0xaa, 0xaa, 0x02)
	}
	if !pr.tmpl.matches(real) {
		t.Fatal("missed a real reading")
	}
}

// naiveTail is tailMatches by backtracking, the reference it must equal.
func naiveTail(l *layer, d []byte, at, i int) bool {
	if i == len(l.tail) {
		return true
	}
	f := &l.tail[i]
	try := func(b []byte) bool {
		return at+len(b) <= len(d) && bytes.Equal(d[at:at+len(b)], b) && naiveTail(l, d, at+len(b), i+1)
	}
	switch f.kind {
	case fChoice:
		for _, o := range f.opts {
			if try(o) {
				return true
			}
		}
		return false
	case fHex:
		return try(f.hex)
	}
	n := f.bits / 8
	if at+n > len(d) || f.kind == fConst && beUint(d[at:at+n])&f.fixedMask() != f.value {
		return false
	}
	return naiveTail(l, d, at+n, i+1)
}

// tailMatches agrees with backtracking on random tails over a two-letter
// alphabet, with prefix-free choices among random runs and masked consts.
func TestTailMatchesAgreesWithBacktracking(t *testing.T) {
	r := newPRNG([32]byte{7})
	pick := func(n int) int { return int(r.Uint64() % uint64(n)) }
	str := func() []byte {
		b := make([]byte, 1+pick(3))
		for i := range b {
			b[i] = []byte{0xaa, 0xbb}[pick(2)]
		}
		return b
	}
	// options draws up to three prefix-free strings.
	options := func() string {
		var opts []string
		var got [][]byte
	draw:
		for range 3 {
			o := str()
			for _, g := range got {
				if bytes.HasPrefix(o, g) || bytes.HasPrefix(g, o) {
					continue draw
				}
			}
			got = append(got, o)
			opts = append(opts, fmt.Sprintf(`"0x%x"`, o))
		}
		return strings.Join(opts, ",")
	}
	runs, accepted := 0, 0
	for range 400 {
		fs := []string{`{"name":"c","kind":"choice","options":[` + options() + `]}`}
		for i := range pick(5) {
			switch pick(4) {
			case 0:
				fs = append(fs, fmt.Sprintf(`{"name":"c%d","kind":"choice","options":[%s]}`, i, options()))
			case 1:
				fs = append(fs, fmt.Sprintf(`{"name":"h%d","kind":"hex","hex":"0x%x"}`, i, str()))
			case 2:
				fs = append(fs, fmt.Sprintf(`{"name":"r%d","bytes":%d,"kind":"random"}`, i, 1+pick(2)))
			default:
				fs = append(fs, fmt.Sprintf(`{"name":"k%d","bytes":1,"kind":"const","value":%d,"mask":%d}`, i, 0xaa&0xf0, 0xf0))
			}
		}
		p, err := CompileJSON([]byte(templateSpec(`"size":60,`, strings.Join(fs, ","))), CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		l := p.preludes[0].tmpl
		for range 20 {
			d := make([]byte, pick(16))
			for i := range d {
				d[i] = []byte{0xaa, 0xbb}[pick(2)]
			}
			got, want := l.tailMatches(d, 0), naiveTail(l, d, 0, 0)
			if got != want {
				t.Fatalf("%v on %x: %v, backtracking %v", fs, d, got, want)
			}
			runs++
			if got {
				accepted++
			}
		}
	}
	if accepted < runs/20 {
		t.Fatalf("only %d of %d inputs parse, too few to test", accepted, runs)
	}
}

// Length fields' edge cases from review: each bound is the writer's, and a
// length the field can't hold never matches its truncation.
func TestTemplateLengthBounds(t *testing.T) {
	for spec, want := range map[string]string{
		// A trimmed tail's shortest datagram would make this negative.
		templateSpec("", `{"name":"l","bytes":1,"kind":"length","of":"datagram","adjust":-3},{"name":"c","kind":"choice","options":["0x01","0x0203"]}`): "can't hold",
		// match_next's floor is the longest tail, so 3−3 = 0 is the least.
		templateSpec(`"size":"match_next","size_fallback":40,`, `{"name":"l","bytes":2,"kind":"length","of":"rest","adjust":-3},{"name":"c","kind":"choice","options":["0x01","0x020304"]}`): "",
		// The least adjust would wrap if negated.
		templateSpec(`"size":9,`, `{"name":"l","bytes":8,"kind":"length","of":"rest","adjust":-9223372036854775808}`): "can't hold",
		// 1 + (2^63 − 1) = 2^63 fits eight bytes, unsigned.
		templateSpec(`"size":9,`, `{"name":"l","bytes":8,"kind":"length","of":"rest","adjust":9223372036854775807}`): "",
		// A legacy template keeps its old check and message.
		templateSpec(`"size":40,`, `{"name":"l","bytes":1,"kind":"length","of":"datagram","adjust":-10}`):  "",
		templateSpec(`"size":40,`, `{"name":"l","bytes":1,"kind":"length","of":"datagram","adjust":-100}`): "too narrow for 40-byte",
	} {
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q", spec, err, want)
		}
	}
	// A one-byte varint of the rest holds 0–63. A 65-byte datagram's 64
	// would truncate to the byte 0x00, which must not match.
	p := compileSpec(t, templateSpec(`"size":64,`, `{"name":"l","bytes":1,"kind":"length","of":"rest","varint":true}`))
	l := p.preludes[0].tmpl
	if d := make([]byte, 65); l.matches(d) {
		t.Fatal("a length the field can't hold matched its truncation")
	}
	d := make([]byte, 64)
	d[0] = 63
	if !l.matches(d) {
		t.Fatal("a 64-byte datagram's length of 63 didn't match")
	}
}

// The long-header note reads a template's first bit from its choice when
// it has no fixed prefix: 0x00 options never make a long header, a 0x80
// one can.
func TestTemplateFirstBitFromChoice(t *testing.T) {
	for opts, want := range map[string]bool{
		`["0x00","0x0102"]`: false,
		`["0x00","0x80"]`:   true,
		`["0x80"]`:          true,
	} {
		p := compileSpec(t, `{"shaping":1,"prelude":[{"when":"flow_start","size":1252,"content":{"template":[{"name":"c","kind":"choice","options":`+opts+`},{"name":"r","bytes":200,"kind":"random"}]}}]}`)
		if got := p.preludes[0].longHeaderAtLeast1200(capWire); got != want {
			t.Errorf("%s: long header %v, want %v", opts, got, want)
		}
	}
}
