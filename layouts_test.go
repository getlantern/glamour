package glamour

import "testing"

// builtinSpecs build each built-in content with a declared layout.
var builtinSpecs = map[string]string{
	"stun":     `{"stun_binding_request":{}}`,
	"utp_syn":  `{"utp_syn":{}}`,
	"dns one":  `{"dns_query":{"names":["a.example"],"qtype":"AAAA"}}`,
	"dns many": `{"dns_query":{"names":["a.example","bb.example"],"qtype":16}}`,
}

// Every datagram a built-in content's builder writes parses under its
// declared layout: each const field holds its value, a timestamp the
// clock's, and the bits fixedBits proves fixed are fixed. So the layout the
// compiler reasons from is the content the client sends.
func TestBuiltinLayouts(t *testing.T) {
	for name, content := range builtinSpecs {
		spec := `{"shaping":1,"prelude":[{"when":"flow_start","content":` + content + `}]}`
		for seed := byte(0); seed < 64; seed++ {
			f := clientFlow(t, spec, seed)
			pr := f.p.preludes[0]
			l := pr.layout()
			if l == nil {
				t.Fatalf("%s: no layout", name)
			}
			for _, now := range []int64{0, 1e3, 7e9 + 123456, 1 << 50} {
				buf := make([]byte, capWire)
				n := pr.build(buf, f, 0, now)
				d := buf[:n]
				if n < l.hdrLen || n > pr.maxSize(capWire) {
					t.Fatalf("%s: %d bytes, layout %d, max %d", name, n, l.hdrLen, pr.maxSize(capWire))
				}
				for i := range l.fields {
					fl := &l.fields[i]
					got := getField(d, fl)
					switch fl.kind {
					case fConst:
						if got != fl.value {
							t.Fatalf("%s seed %d: %s = %#x, layout says %#x", name, seed, fl.name, got, fl.value)
						}
					case fTimestamp:
						if want := f.clk.stamp(fl, now); got != want {
							t.Fatalf("%s: %s = %d at %d, want %d", name, fl.name, got, now, want)
						}
					}
				}
				// The whole datagram: the layout's prefix and any tail
				// fixedBits knows, such as a lone DNS name's question.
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

// The layouts compile, and STUN's and uTP's cover their whole datagram.
func TestBuiltinLayoutSizes(t *testing.T) {
	for c, want := range map[uint8]int{cSTUN: 20, cUTPSyn: 20, cDNS: 12} {
		if got := builtinLayouts[c].hdrLen; got != want {
			t.Errorf("%s: layout is %d bytes, want %d", contentNames[c], got, want)
		}
	}
}
