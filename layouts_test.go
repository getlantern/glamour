package glamour

import "testing"

// builtinSpecs are a prelude rule's content (and size, where it needs
// one) for each built-in content with a declared layout.
var builtinSpecs = map[string]string{
	"stun":           `"content":{"stun_binding_request":{}}`,
	"utp_syn":        `"content":{"utp_syn":{}}`,
	"dns one":        `"content":{"dns_query":{"names":["a.example"],"qtype":"AAAA"}}`,
	"dns many":       `"content":{"dns_query":{"names":["a.example","bb.example"],"qtype":16}}`,
	"dns same width": `"content":{"dns_query":{"names":["a.example","b.example"]}}`,
	// A name given twice, or with a trailing dot, is one option.
	"dns repeated":  `"content":{"dns_query":{"names":["a.example","a.example.","bb.example","a.example"]}}`,
	"invalid v1":    `"size":1200,"content":{"quic_invalid_initial":{"version":"0x00000001","dcid_len":8}}`,
	"invalid v2":    `"size":{"uniform":[60,1300]},"content":{"quic_invalid_initial":{"version":"0x6b3343cf","dcid_len":20,"scid_len":20}}`,
	"invalid res":   `"size":1200,"content":{"quic_invalid_initial":{"version":"reserved_random","scid_len":4}}`,
	"invalid draft": `"size":1252,"content":{"quic_invalid_initial":{"version":"draft_random","dcid_len":0,"scid_len":0}}`,
}

func builtinPrelude(t testing.TB, name string) string {
	return `{"shaping":1,"prelude":[{"when":"flow_start",` + builtinSpecs[name] + `}]}`
}

// Every datagram a built-in content's builder writes parses under its
// declared layout (matches): each const holds its value in the bits it
// fixes, each hex and choice its bytes, each length its value, a timestamp
// the clock's, and every bit fixedBits proves fixed is. So the layout the
// compiler reasons from is the content the client sends.
func TestBuiltinLayouts(t *testing.T) {
	for name := range builtinSpecs {
		for seed := byte(0); seed < 64; seed++ {
			f := clientFlow(t, builtinPrelude(t, name), seed)
			pr := f.p.preludes[0]
			l := pr.layout()
			if l == nil {
				t.Fatalf("%s: no layout", name)
			}
			for _, now := range []int64{0, 1e3, 7e9 + 123456, 1 << 50} {
				buf := make([]byte, capWire)
				n := pr.generate(buf, f, nil, now)
				d := buf[:n]
				if n < l.hdrLen+l.tailMin || n > pr.maxSize(capWire) {
					t.Fatalf("%s: %d bytes, layout %d+%d, max %d", name, n, l.hdrLen, l.tailMin, pr.maxSize(capWire))
				}
				if !l.matches(d) {
					t.Fatalf("%s seed %d: %x doesn't parse under its layout", name, seed, d)
				}
				for i := range l.fields {
					if fl := &l.fields[i]; fl.kind == fTimestamp {
						if got, want := getField(d, fl), f.clk.stamp(fl, now); got != want {
							t.Fatalf("%s: %s = %d at %d, want %d", name, fl.name, got, now, want)
						}
					}
				}
				ones, zeros := pr.fixedBits(n)
				for i := range n {
					if d[i]&ones[i] != ones[i] || ^d[i]&zeros[i] != zeros[i] {
						t.Fatalf("%s seed %d: byte %d = %#02x, but fixedBits says ones %#02x zeros %#02x", name, seed, i, d[i], ones[i], zeros[i])
					}
				}
			}
		}
	}
}

// The static layouts compile, and STUN's and uTP's cover their whole
// datagram.
func TestBuiltinLayoutSizes(t *testing.T) {
	for c, want := range map[uint8]int{cSTUN: 20, cUTPSyn: 20} {
		if got := builtinLayouts[c].hdrLen; got != want {
			t.Errorf("%s: layout is %d bytes, want %d", contentNames[c], got, want)
		}
	}
}

// What the inject check proves of each built-in content, pinned: which bits
// of each byte are known, the rest of the datagram free. A layout that
// claims less (a const made random, a name dropped) would stop specs that
// compile today from compiling, and one that claims more is caught by
// TestBuiltinLayouts.
func TestBuiltinFixedBytes(t *testing.T) {
	type span struct {
		from, to int
		mask     byte
	}
	one := len("\x01a\x07example\x00") // an encoded name
	for name, known := range map[string][]span{
		"stun":           {{0, 8, 0xff}},
		"utp_syn":        {{0, 2, 0xff}, {8, 20, 0xff}},
		"dns one":        {{2, 12 + one + 4, 0xff}},
		"dns many":       {{2, 12, 0xff}},
		"dns repeated":   {{2, 12, 0xff}},
		"dns same width": {{2, 12, 0xff}, {12 + one, 12 + one + 4, 0xff}},
		// The type bits, the version, the DCID length, the SCID length and
		// the token length, then the Length varint's two width bits.
		"invalid v1":    {{0, 1, 0xf0}, {1, 6, 0xff}, {14, 16, 0xff}, {16, 17, 0xc0}},
		"invalid v2":    {{0, 1, 0xf0}, {1, 6, 0xff}, {26, 27, 0xff}, {47, 48, 0xff}, {48, 49, 0xc0}},
		"invalid res":   {{0, 1, 0xf0}, {1, 5, 0x0f}, {5, 7, 0xff}, {11, 12, 0xff}, {12, 13, 0xc0}},
		"invalid draft": {{0, 1, 0xf0}, {1, 4, 0xff}, {5, 8, 0xff}, {8, 9, 0xc0}},
	} {
		pr := compileSpec(t, builtinPrelude(t, name)).preludes[0]
		n := pr.maxSize(capWire)
		ones, zeros := pr.fixedBits(n)
		for i := range n {
			want := byte(0)
			for _, r := range known {
				if i >= r.from && i < r.to {
					want = r.mask
				}
			}
			if got := ones[i] | zeros[i]; got != want {
				t.Fatalf("%s: byte %d has known bits %#02x, want %#02x", name, i, got, want)
			}
		}
	}
}
