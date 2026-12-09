package glamour

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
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
	_, err := CompileJSON([]byte(templateSpec(`"size":2,`, `{"name":"c","kind":"choice","options":["0x01","0x010203"]}`)), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "size: must be 3") {
		t.Errorf("small size: %v", err)
	}
	// Framing headers take none of it.
	for _, f := range []string{
		`{"name":"a","bytes":1,"kind":"const","value":0,"mask":1}`,
		`{"name":"a","bytes":2,"kind":"length","of":"rest"}`,
		`{"name":"h","kind":"hex","hex":"0x01"}`,
		`{"name":"r","bytes":12,"kind":"random"}`,
	} {
		js := `{"shaping":1,"framing":{"stages":[{"header":[` + f + `]}]}}`
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("a framing header took %s", f)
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
				n := pr.generate(buf, fl, nil, 0)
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
