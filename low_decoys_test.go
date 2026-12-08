package glamour

import (
	"bytes"
	"strings"
	"testing"
)

const lowKey = `"key":{"kdf":"hkdf-sha256","info":"low"},`

// serverNorm is a server's normalizer for p, with p's keys under testKey,
// as PacketConn builds it.
func serverNorm(t testing.TB, p *Program) *initialState {
	t.Helper()
	k, err := p.deriveKeys(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return &initialState{tagK: k}
}

// keyedFlow is clientFlow with testKey, which a low decoy's tag needs.
func keyedFlow(t testing.TB, spec string, seed byte) *flow {
	t.Helper()
	p := compileSpec(t, spec)
	var s [32]byte
	s[0] = seed
	f, err := p.newFlow(Env{Role: RoleClient, Seed: &s, Key: testKey}, clock{}, false)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// A decoy offset below 8192 needs a server that checks its tag, so it puts
// a spec at levelLowDecoys, from initial or a rule, and nothing else does.
func TestLowDecoysLevel(t *testing.T) {
	for js, want := range map[string]int{
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":100,"size":8}]}}`:                                                                                              levelLowDecoys,
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":{"uniform":[4000,9000]},"size":8}]}}`:                                                                          levelLowDecoys,
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":0,"client_hello":{"sni":"a.example"}}]}}`:                                                                      levelLowDecoys,
		`{"shaping":1,` + lowKey + `"rules":[` + iniRule("", `[{"insert":{"frame":"crypto","offset":4096,"size":8}}]`) + `]}`:                                                    levelLowDecoys,
		`{"shaping":1,` + lowKey + `"rules":[` + iniRule("", `[{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"insert":{"frame":"crypto","offset":0,"size":8}}]}]}]`) + `]}`: levelLowDecoys,
		`{"shaping":1,"initial":{"decoy":[{"offset":8192,"size":8}]}}`:                                                                                                           1,
		iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":8192,"size":4,"fill":"zero"}}]`)):                                                                             levelEngineRules,
	} {
		if p := compileSpec(t, js); p.Level() != want {
			t.Errorf("%s: level %d, want %d", js, p.Level(), want)
		}
	}
}

// A low decoy carries an 8-byte keyed tag, so it needs a key and room for
// the tag in bytes that are random anyway.
func TestLowDecoysNeedTagRoom(t *testing.T) {
	for js, want := range map[string]string{
		`{"shaping":1,"initial":{"decoy":[{"offset":100,"size":8}]}}`:                                                        "declares no key",
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":100,"size":{"uniform":[4,16]}}]}}`:                         "random fill of 8 bytes or more",
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":100,"size":8,"fill":"zero"}]}}`:                            "random fill of 8 bytes or more",
		`{"shaping":1,` + lowKey + `"rules":[` + iniRule("", `[{"insert":{"frame":"crypto","offset":100,"size":7}}]`) + `]}`: "random fill of 8 bytes or more",
	} {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", js, err, want)
		}
	}
}

// A low decoy lands at or past the ClientHello's end, as close as its
// offset allows, and a server with the spec's key strips it: the dual
// ClientHello program's decoy ClientHello just past the end, and
// Pakistan's 4096.
func TestLowDecoysPlacedAndStripped(t *testing.T) {
	ch := testClientHello(300)
	for spec, want := range map[string]int{
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":0,"client_hello":{"sni":"a.example"}}]}}`:                  len(ch),
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":4096,"size":8}]}}`:                                         4096,
		`{"shaping":1,` + lowKey + `"rules":[` + iniRule("", `[{"insert":{"frame":"crypto","offset":10,"size":12}}]`) + `]}`: len(ch),
	} {
		p := compileSpec(t, spec)
		for _, version := range []uint32{quicVersion1, quicVersion2} {
			got := encodeOne(t, keyedFlow(t, spec, 1), buildInitial(t, version, cryptoFrame(0, ch), 1252))
			var at []int
			for _, f := range openInitial(t, version, got) {
				if f.kind == 0x06 && f.off >= len(ch) {
					at = append(at, f.off)
				}
			}
			if len(at) != 1 || at[0] != want {
				t.Fatalf("%s: decoys at %v, want %d", spec, at, want)
			}
			// A server without the key keeps it, as one from before
			// glamour_v1.5 does; with the key it strips it.
			keyless := append([]byte(nil), got...)
			var none initialState
			if none.normalize(keyless) && bytes.Equal(stream(t, openInitial(t, version, keyless)), ch) {
				t.Fatalf("%s: a keyless normalizer stripped a low decoy", spec)
			}
			if !serverNorm(t, p).normalize(got) || !bytes.Equal(stream(t, openInitial(t, version, got)), ch) {
				t.Fatalf("%s: the normalizer left the decoy", spec)
			}
		}
	}
	// Another key's tag doesn't verify.
	spec := `{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":4096,"size":8}]}}`
	got := encodeOne(t, keyedFlow(t, spec, 1), buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
	k, _ := compileSpec(t, spec).deriveKeys([]byte("another key, another key, anothe"))
	if (&initialState{tagK: k}).normalize(got) {
		t.Fatal("a decoy's tag verified under another key")
	}
}

// After a HelloRetryRequest the second ClientHello follows the first in the
// same CRYPTO stream. A retransmission can pack it beside the first one's
// header (quic-go refills one Initial from every lost CRYPTO frame), so the
// normalizer must keep data just past the first ClientHello that carries
// no decoy's tag, with the spec's key or without.
func TestNormalizeLeavesSecondClientHello(t *testing.T) {
	first := testClientHello(300)
	second := testClientHello(260)
	end := len(first)
	p := compileSpec(t, `{"shaping":1,`+lowKey+`"initial":{"decoy":[{"offset":0,"size":8}]}}`)
	for name, frames := range map[string][]byte{
		"alone":                cryptoFrame(end, second),
		"alone, out of order":  append(cryptoFrame(end+100, second[100:]), cryptoFrame(end, second[:100])...),
		"beside the first":     append(cryptoFrame(0, first[:200]), cryptoFrame(end, second[:200])...),
		"beside all the first": append(cryptoFrame(end, second[:150]), cryptoFrame(0, first)...),
	} {
		pkt := buildInitial(t, quicVersion1, frames, 1252)
		for _, s := range []*initialState{{}, serverNorm(t, p)} {
			cp := append([]byte(nil), pkt...)
			if s.normalize(cp) || !bytes.Equal(cp, pkt) {
				t.Fatalf("%s: the normalizer changed a second ClientHello's Initial", name)
			}
		}
	}
}

// A client puts no decoy into an Initial that already carries second
// ClientHello data, which a decoy could land on.
func TestLowDecoysSkipBothClientHellos(t *testing.T) {
	first := testClientHello(300)
	second := testClientHello(260)
	pkt := buildInitial(t, quicVersion1, append(cryptoFrame(0, first), cryptoFrame(len(first), second[:200])...), 1252)
	for _, spec := range []string{
		`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":0,"size":8}]}}`,
		`{"shaping":1,` + lowKey + `"rules":[` + iniRule("", `[{"insert":{"frame":"crypto","offset":0,"size":8}},{"insert":{"frame":"ping"}}]`) + `]}`,
	} {
		got := encodeOne(t, keyedFlow(t, spec, 1), pkt)
		var crypto [][2]int
		for _, f := range openInitial(t, quicVersion1, got) {
			if f.kind == 0x06 {
				crypto = append(crypto, [2]int{f.off, len(f.data)})
			}
		}
		if len(crypto) != 2 || crypto[0] != [2]int{0, len(first)} || crypto[1] != [2]int{len(first), 200} {
			t.Fatalf("%s: CRYPTO frames %v beside a second ClientHello", spec, crypto)
		}
	}
}

// A decoy's tag is public, as anyone can open an Initial, so it is made
// under its own key, never the one framing and template tags use.
func TestDecoyTagKeyIsSeparate(t *testing.T) {
	k, err := compileSpec(t, `{"shaping":1,`+lowKey+`"initial":{"decoy":[{"offset":0,"size":8}]}}`).deriveKeys(testKey)
	if err != nil {
		t.Fatal(err)
	}
	if k.decoyK0 == 0 && k.decoyK1 == 0 || k.decoyK0 == k.tagK0 && k.decoyK1 == k.tagK1 {
		t.Fatal("decoy tags share the framing tag key")
	}
}
