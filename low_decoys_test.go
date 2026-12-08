package glamour

import (
	"bytes"
	"testing"
)

// A decoy offset below 8192 needs the floorless normalizer, so it puts a
// spec at levelLowDecoys, from initial or a rule, and nothing else does.
func TestLowDecoysLevel(t *testing.T) {
	for js, want := range map[string]int{
		`{"shaping":1,"initial":{"decoy":[{"offset":100,"size":8}]}}`:                                                                     levelLowDecoys,
		`{"shaping":1,"initial":{"decoy":[{"offset":{"uniform":[4000,9000]},"size":8}]}}`:                                                 levelLowDecoys,
		iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":4096,"size":4}}]`)):                                                    levelLowDecoys,
		iniSpec(iniRule("", `[{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"insert":{"frame":"crypto","offset":0,"size":4}}]}]}]`)): levelLowDecoys,
		`{"shaping":1,"initial":{"decoy":[{"offset":8192,"size":8}]}}`:                                                                    1,
		iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":8192,"size":4}}]`)):                                                    levelEngineRules,
	} {
		if p := compileSpec(t, js); p.Level() != want {
			t.Errorf("%s: level %d, want %d", js, p.Level(), want)
		}
	}
}

// A low decoy lands at or past the ClientHello's end, as close as its
// offset allows, and the normalizer strips it: the dual-ClientHello
// program's "just past the ClientHello" and Pakistan's 4096.
func TestLowDecoysPlacedAndStripped(t *testing.T) {
	ch := testClientHello(300)
	for spec, want := range map[string]int{
		`{"shaping":1,"initial":{"decoy":[{"offset":0,"size":8,"fill":"zero"}]}}`:    len(ch),
		`{"shaping":1,"initial":{"decoy":[{"offset":4096,"size":8,"fill":"zero"}]}}`: 4096,
		iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":10,"size":8}}]`)): len(ch),
	} {
		for _, version := range []uint32{quicVersion1, quicVersion2} {
			got := encodeOne(t, clientFlow(t, spec, 1), buildInitial(t, version, cryptoFrame(0, ch), 1252))
			var at []int
			for _, f := range openInitial(t, version, got) {
				if f.kind == 0x06 && f.off >= len(ch) {
					at = append(at, f.off)
				}
			}
			if len(at) != 1 || at[0] != want {
				t.Fatalf("%s: decoys at %v, want %d", spec, at, want)
			}
			var s initialState
			if !s.normalize(got) || !bytes.Equal(stream(t, openInitial(t, version, got)), ch) {
				t.Fatalf("%s: the normalizer left the decoy", spec)
			}
		}
	}
}

// After a HelloRetryRequest the second ClientHello follows the first in the
// same CRYPTO stream, in Initials that carry no ClientHello header: the
// normalizer, which strips only from a packet with the header, leaves its
// frames alone however close they sit to the first one's end.
func TestNormalizeLeavesSecondClientHello(t *testing.T) {
	first := testClientHello(300)
	second := testClientHello(260)
	end := len(first)
	for _, frames := range [][]byte{
		cryptoFrame(end, second),
		append(cryptoFrame(end+100, second[100:]), cryptoFrame(end, second[:100])...),
	} {
		pkt := buildInitial(t, quicVersion1, frames, 1252)
		cp := append([]byte(nil), pkt...)
		var s initialState
		if s.normalize(cp) || !bytes.Equal(cp, pkt) {
			t.Fatal("the normalizer changed a second ClientHello's Initial")
		}
	}
}
