package glamour

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const iniOut = `"unit":"quic.initial","dir":"out"`

const dnsOut = `"unit":"dns.query","dir":"out"`

func iniRule(where, do string) string {
	on := iniOut
	if where != "" {
		on += `,"where":` + where
	}
	return `{"on":{` + on + `},"do":` + do + `}`
}

func iniSpec(rules ...string) string {
	return `{"shaping":1,"rules":[` + strings.Join(rules, ",") + `]}`
}

func TestInitialRulesCompileRejects(t *testing.T) {
	split := `[{"split":{"field":"crypto","pieces":3}}]`
	framed := ""
	for _, name := range BuiltinNames() {
		p, err := Builtin(name)
		if err != nil || !p.HasFraming() {
			continue
		}
		b, _ := BuiltinJSON(name)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m["rules"] = json.RawMessage(`[` + iniRule("", split) + `]`)
		out, _ := json.Marshal(m)
		framed = string(out)
		break
	}
	if framed == "" {
		t.Fatal("no framed builtin")
	}
	cases := []struct{ spec, want string }{
		{`{"shaping":1,"initial":{"ping":1},"rules":[` + iniRule("", split) + `]}`, "both initial and a quic.initial rule"},
		{framed, "framing"},
		{iniSpec(iniRule("", `[{"drop":{}}]`)), "quic.initial takes split"},
		{iniSpec(iniRule("", `[{"duplicate":{}}]`)), "quic.initial takes split"},
		{iniSpec(iniRule("", `[{"inject":{"size":40,"content":{"random":{}}}}]`)), "quic.initial takes split"},
		{iniSpec(iniRule("", `[{"delay":{"ms":5}}]`)), "quic.initial takes split"},
		{iniSpec(`{"on":{"unit":"quic.datagram","dir":"out"},"do":` + split + `}`), "act on quic.initial"},
		{iniSpec(iniRule(`{"flow_start":true}`, split)), "quic.datagram predicates"},
		{iniSpec(iniRule(`{"every_packets":2}`, split)), "quic.datagram predicates"},
		{iniSpec(iniRule(`{"carries":"server_hello"}`, split)), "carries: unknown value"},
		{iniSpec(`{"on":{"unit":"quic.datagram","dir":"out","where":{"carries":"client_hello"}},"do":[{"drop":{}}]}`), "applies to quic.initial"},
		{iniSpec(`{"on":{"unit":"quic.initial","dir":"in"},"do":` + split + `}`), "reserved"},
		{iniSpec(iniRule("", `[{"split":{"field":"frames","pieces":3}}]`)), "split.field"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto"}}]`)), "split.pieces: missing"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":9}}]`)), "values must be 1–8"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":{"uniform":[1,3]},"at":["tls.sni.middle"]}}]`)), "at least 2"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3,"at":["crypto.end"]}}]`)), "split.at"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3,"at":["tls.sni.middle","tls.sni.middle"]}}]`)), "split.at"},
		{iniSpec(iniRule("", `[{"reorder":{"field":"header","order":"reverse"}}]`)), "reorder.field"},
		{iniSpec(iniRule("", `[{"reorder":{"field":"crypto","order":"sort"}}]`)), "reorder.order"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"stream"}}]`)), "ping, ack or crypto"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ping","largest":70000}}]`)), "ping takes count and at"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack"}}]`)), "insert.largest: missing"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack","largest":70000,"count":1}}]`)), "ack takes largest, ranges and at"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack","largest":65535}}]`)), "values must be 65536 to 2^30−1"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack","largest":1073741824}}]`)), "values must be 65536 to 2^30−1"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack","largest":70000,"ranges":5}}]`)), "insert.ranges: values must be 0–4"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ack","largest":70000}},{"insert":{"frame":"ack","largest":70000}}]`)), "fake ACKs, over the cap of 1"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":5}},{"insert":{"frame":"ack","largest":70000}}]`)), "over the cap of 32"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","size":4}}]`)), "insert.offset: missing"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"count":1,"size":4}}]`)), "crypto takes offset"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":-1,"size":4}}]`)), "0 or more"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000}}]`)), "needs size or client_hello"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":1025}}]`)), "size: values must be 1–1024"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":4,"fill":"ones"}}]`)), "fill: unknown value"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":4,"client_hello":{"sni":"a.example"}}}]`)), "client_hello replaces size and fill"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":4}},{"insert":{"frame":"crypto","offset":9000,"size":4}},{"insert":{"frame":"crypto","offset":9000,"size":4}}]`)), "decoys, over the cap of 2"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":4,"at":"middle"}}]`)), "before_crypto or after_crypto"},
		{iniSpec(iniRule("", `[{"tamper":{"field":"header.spin","value":1}}]`)), "tampers header.reserved_bits"},
		{iniSpec(iniRule("", `[{"tamper":{"field":"header.reserved_bits","op":"add","value":1}}]`)), "set, or or xor"},
		{iniSpec(iniRule("", `[{"tamper":{"field":"header.reserved_bits"}}]`)), "tamper.value: missing"},
		{iniSpec(iniRule("", `[{"tamper":{"field":"header.reserved_bits","value":{"uniform":[0,3]}}}]`)), "takes 1–3"},
		{iniSpec(iniRule("", `[{"tamper":{"field":"header.reserved_bits","value":4}}]`)), "takes 1–3"},
		{`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"tamper":{"field":"header.reserved_bits","value":1}}]}]}`, "act on quic.initial"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ping","count":5}}]`)), "values must be 0–4"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ping","at":"middle"}}]`)), "insert.at"},
		{iniSpec(iniRule("", `[{"insert":{"frame":"ping","count":3}},{"insert":{"frame":"ping","count":2}}]`)), "PINGs, over the cap"},
		{iniSpec(iniRule("", `[{"pad":{}}]`)), "needs lead or between"},
		{iniSpec(iniRule("", `[{"pad":{"lead":2000}}]`)), "values must be 0–1024"},
		{iniSpec(iniRule("", `[{"encode":{"field":"crypto.type","width":2}}]`)), "encode.field"},
		{iniSpec(iniRule("", `[{"encode":{"field":"crypto.offset"}}]`)), "encode.width: missing"},
		{iniSpec(iniRule("", `[{"encode":{"field":"crypto.offset","width":9}}]`)), "values must be 1–8"},
		// Seven extra frame headers of 5 bytes are over the 32-byte reserve.
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":8}}]`)), "over the cap of 32"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":7}},{"insert":{"frame":"ping","count":3}}]`)), "over the cap of 32"},
		// A choose is bounded by its costliest branch, on top of what came
		// before: 30 bytes of splits, then 3 PINGs in one branch.
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":7}},{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"insert":{"frame":"ping","count":3}}]}]}]`)), "over the cap of 32"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":6}},{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"insert":{"frame":"ping","count":4}},{"split":{"field":"crypto","pieces":7}}]}]}]`)), "over the cap of 32"},
		// Each SNI split may add a frame beyond the ones before it.
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":7}},{"split":{"field":"crypto","pieces":2,"at":["tls.sni.middle"]}}]`)), "over the cap of 32"},
		{iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3},"reorder":{"field":"crypto","order":"reverse"}}]`)), "exactly one action"},
		{iniSpec(iniRule("", `[{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[]}]},{"split":{"field":"crypto","pieces":2}}]`)), "must end its list"},
	}
	for _, c := range cases {
		_, err := CompileJSON([]byte(c.spec), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s\n  got %v, want %q", c.spec, err, c.want)
		}
	}
	// At the bound: six extra headers and two PINGs fill the reserve.
	if _, err := CompileJSON([]byte(iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":7}},{"insert":{"frame":"ping","count":2}}]`))), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestInitialRulesLevelAndGrowth(t *testing.T) {
	p, err := CompileJSON([]byte(iniSpec(
		iniRule(`{"carries":"client_hello"}`, `[{"split":{"field":"crypto","pieces":{"uniform":[2,4]},"at":["tls.sni.middle"]}},{"insert":{"frame":"ping","count":2}}]`),
		`{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":{"random":{}}}}]}`,
	)), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Level() != levelInitialRules || p.Class() != ClientOnly {
		t.Fatalf("level %d, class %s", p.Level(), p.Class())
	}
	if g := p.initialGrowth(); g != 3*maxCryptoFrameHdr+2 {
		t.Fatalf("growth %d", g)
	}
	if int(p.QUICHints(false).InitialPacketSize) != 1232-p.initialGrowth() {
		t.Fatalf("hints %+v leave no room for the growth", p.QUICHints(false))
	}
	ex := p.Explain()
	for _, want := range []string{"rule[0]:     on quic.initial out, carries client_hello; split CRYPTO into uniform[2,4] pieces, one cut inside the SNI, insert 2 PINGs at random", "rule[1]:     on quic.datagram out"} {
		if !strings.Contains(ex, want) {
			t.Fatalf("Explain lacks %q:\n%s", want, ex)
		}
	}
	// Fillers reserve the whole cap, as initial's padding does.
	f, err := CompileJSON([]byte(iniSpec(iniRule("", `[{"pad":{"lead":10}}]`))), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if f.initialGrowth() != capInitialGrowth {
		t.Fatalf("pad reserves %d", f.initialGrowth())
	}
	// Datagram rules alone stay at their level.
	d := compileRules(t, `[{"on":{`+dgOut+`},"do":[{"duplicate":{}}]}]`)
	if d.Level() != levelRules || d.initialGrowth() != 0 {
		t.Fatalf("datagram rules: level %d, growth %d", d.Level(), d.initialGrowth())
	}
}

// The rule form of splitSpec does what initial does: the CRYPTO stream is
// intact, the SNI is never whole, and the packet keeps its length.
func TestInitialRuleSplitRoundTrip(t *testing.T) {
	spec := iniSpec(iniRule("", `[
		{"split":{"field":"crypto","pieces":{"uniform":[2,6]},"at":["tls.sni.middle"]}},
		{"reorder":{"field":"crypto","order":"shuffle"}},
		{"insert":{"frame":"ping","count":{"uniform":[0,2]}}}]`))
	ch := testClientHello(300)
	shuffled := false
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		for seed := byte(0); seed < 64; seed++ {
			pkt := buildInitial(t, version, cryptoFrame(0, ch), 1252)
			orig := append([]byte(nil), pkt...)
			got := encodeOne(t, clientFlow(t, spec, seed), pkt)
			if !bytes.Equal(pkt, orig) {
				t.Fatal("rewrite changed the caller's packet")
			}
			if len(got) != len(pkt) {
				t.Fatalf("length %d, want %d", len(got), len(pkt))
			}
			frames := openInitial(t, version, got)
			if !bytes.Equal(stream(t, frames), ch) {
				t.Fatal("CRYPTO stream changed")
			}
			n := countKind(frames, 0x06)
			if n < 2 || n > 6 || countKind(frames, 0x01) > 2 {
				t.Fatalf("seed %d: %d CRYPTO frames, %d PINGs", seed, n, countKind(frames, 0x01))
			}
			for _, fr := range frames {
				if fr.kind == 0x06 && bytes.Contains(fr.data, []byte(testSNI)) {
					t.Fatalf("seed %d: a CRYPTO frame carries the whole SNI", seed)
				}
			}
			offs := cryptoOffsets(frames)
			for i := 1; i < len(offs); i++ {
				shuffled = shuffled || offs[i] < offs[i-1]
			}
		}
	}
	if !shuffled {
		t.Fatal("reorder shuffle never moved a CRYPTO frame")
	}
}

// Steps apply in the order the list gives them.
func TestInitialRuleStepOrder(t *testing.T) {
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	kinds := func(spec string) string {
		frames, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt)))
		var b strings.Builder
		for _, f := range frames {
			switch f.kind {
			case 0x01:
				b.WriteByte('P')
			case 0x06:
				b.WriteByte('C')
			default:
				b.WriteByte('?')
			}
		}
		return b.String()
	}
	split := `{"split":{"field":"crypto","pieces":2}}`
	ping := `{"insert":{"frame":"ping","count":2,"at":"start"}}`
	rev := `{"reorder":{"field":"frames","order":"reverse"}}`
	if got := kinds(iniSpec(iniRule("", `[`+split+`,`+ping+`,`+rev+`]`))); got != "CCPP" {
		t.Fatalf("insert then reverse: %s", got)
	}
	if got := kinds(iniSpec(iniRule("", `[`+split+`,`+rev+`,`+ping+`]`))); got != "PPCC" {
		t.Fatalf("reverse then insert: %s", got)
	}
	frames, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+split+`,`+rev+`]`)), 1), pkt)))
	if frames[0].off == 0 || frames[1].off != 0 {
		t.Fatalf("reverse kept the CRYPTO order: %d, %d", frames[0].off, frames[1].off)
	}
	// PADDING belongs to the frame it was drawn before: later steps carry
	// it along, and frames they add have none.
	lead := `{"pad":{"lead":100}}`
	pads := func(do string) []int {
		frames, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, iniSpec(iniRule("", do)), 1), pkt)))
		var p []int
		for _, f := range frames {
			p = append(p, f.pad)
		}
		return p
	}
	for do, want := range map[string]string{
		`[` + lead + `,` + ping + `]`:               "[0 0 100]",
		`[` + split + `,` + lead + `,` + rev + `]`:  "[0 100]",
		`[` + lead + `,` + split + `]`:              "[100 0]",
		`[` + split + `,` + lead + `,` + ping + `]`: "[0 0 100 0]",
	} {
		if got := fmt.Sprint(pads(do)); got != want {
			t.Errorf("%s: PADDING %s, want %s", do, got, want)
		}
	}
}

func TestInitialRulePadAndEncode(t *testing.T) {
	spec := iniSpec(iniRule("", `[
		{"pad":{"lead":{"uniform":[100,200]}}},
		{"split":{"field":"crypto","pieces":3}},
		{"pad":{"between":{"uniform":[5,40]}}},
		{"encode":{"field":"crypto.offset","width":4}},
		{"encode":{"field":"crypto.length","width":{"uniform":[3,4]}}}]`))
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
				t.Fatalf("%d frames", len(frames))
			}
			// The lead PADDING was placed before the split, and the first
			// piece keeps it.
			if frames[0].pad < 100 || frames[0].pad > 200 {
				t.Fatalf("seed %d: lead %d", seed, frames[0].pad)
			}
			for _, f := range frames {
				if f.ow != 4 || f.lw != 4 {
					t.Fatalf("seed %d: widths %d/%d, want 4/4", seed, f.ow, f.lw)
				}
			}
			for _, f := range frames[1:] {
				// The second pad step kept the lead, as it has no lead.
				if f.pad < 5 || f.pad > 40 {
					t.Fatalf("seed %d: gap %d", seed, f.pad)
				}
			}
			if !bytes.Equal(stream(t, openInitial(t, version, got)), ch) {
				t.Fatal("CRYPTO stream changed")
			}
		}
	}
}

// Widths are pieces' own: encode before a split carries over to every piece.
func TestInitialRuleEncodeThenSplit(t *testing.T) {
	spec := iniSpec(iniRule("", `[{"encode":{"field":"crypto.offset","width":2}},{"split":{"field":"crypto","pieces":3}}]`))
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	frames, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 3), pkt)))
	if len(frames) != 3 {
		t.Fatalf("%d frames", len(frames))
	}
	for _, f := range frames {
		if f.ow != 2 {
			t.Fatalf("offset width %d, want 2 on every piece", f.ow)
		}
	}
}

func TestInitialRuleTriggers(t *testing.T) {
	ch := testClientHello(300)
	first := buildInitial(t, quicVersion1, cryptoFrame(0, ch[:200]), 1252)
	second := buildInitial(t, quicVersion1, cryptoFrame(200, ch[200:]), 1252)
	split := `[{"split":{"field":"crypto","pieces":3}}]`
	crypto := func(f *flow, pkt []byte) int {
		return countKind(openInitial(t, quicVersion1, encodeOne(t, f, pkt)), 0x06)
	}

	f := clientFlow(t, iniSpec(iniRule(`{"carries":"client_hello"}`, split)), 1)
	if crypto(f, first) != 3 || crypto(f, second) != 1 {
		t.Fatal("carries: client_hello matched the wrong Initial")
	}
	f = clientFlow(t, iniSpec(iniRule(`{"nth":2}`, split)), 1)
	if crypto(f, first) != 1 || crypto(f, second) != 3 {
		t.Fatal("nth 2 matched the wrong Initial")
	}
	// Short-header packets and datagram rules don't count toward nth.
	f = clientFlow(t, iniSpec(iniRule(`{"nth":2}`, split), `{"on":{`+dgOut+`},"do":[]}`), 1)
	crypto(f, first)
	encodeOne(t, f, bytes.Repeat([]byte{0x41}, 100))
	if crypto(f, second) != 3 {
		t.Fatal("a short-header packet counted as an Initial")
	}
	// A rule whose p draws no falls through to the next.
	f = clientFlow(t, iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":2}}]`), iniRule("", split)), 1)
	f.p.initRules[0].p = &dist{kind: distFixed, lo: 0, hi: 0}
	if crypto(f, first) != 3 {
		t.Fatal("p 0 didn't fall through")
	}
}

// A tree that can't be built as drawn sends the Initial as QUIC wrote it:
// no partial split.
func TestInitialRuleAllOrNothing(t *testing.T) {
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, []byte{1, 0, 0, 0}), 1252)
	spec := iniSpec(iniRule("", `[{"insert":{"frame":"ping","at":"start"}},{"split":{"field":"crypto","pieces":7}}]`))
	if got := encodeOne(t, clientFlow(t, spec, 1), pkt); !bytes.Equal(got, pkt) {
		t.Fatal("a split with too few cut positions still rewrote the Initial")
	}
	// A tree that can't be built doesn't fall through to the next rule.
	spec = iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":7}}]`), iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`))
	if got := encodeOne(t, clientFlow(t, spec, 1), pkt); !bytes.Equal(got, pkt) {
		t.Fatal("a rule whose tree failed fell through to the next")
	}
	// Exact steps that don't fit the room leave it alone too.
	tight, _ := tightInitial(t, 0, 4)
	spec = iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`))
	if got := encodeOne(t, clientFlow(t, spec, 1), tight); !bytes.Equal(got, tight) {
		t.Fatal("a split that doesn't fit still rewrote the Initial")
	}
}

// QUIC may already cut the server name between two adjacent frames. An SNI
// cut on that boundary would add an empty CRYPTO frame at the next frame's
// offset; split skips it, and PADDING placed before the split stays single.
func TestInitialRuleSNIAcrossFrames(t *testing.T) {
	ch := testClientHello(300)
	at := bytes.Index(ch, []byte(testSNI)) + len(testSNI)/2
	frames := append(cryptoFrame(0, ch[:at]), cryptoFrame(at, ch[at:])...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	spec := iniSpec(iniRule("", `[{"pad":{"lead":50}},{"split":{"field":"crypto","pieces":2,"at":["tls.sni.middle"]}}]`))
	for seed := byte(0); seed < 255; seed++ {
		got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, seed), pkt)))
		pad := 0
		for _, f := range got {
			pad += f.pad
			if f.kind == 0x06 && len(f.data) == 0 {
				t.Fatalf("seed %d: an empty CRYPTO frame", seed)
			}
		}
		if pad != 50 || got[0].pad != 50 {
			t.Fatalf("seed %d: %d PADDING bytes placed, %d first; want 50 first", seed, pad, got[0].pad)
		}
	}
}

// Pieces go back to the frame they came from, even when an empty CRYPTO
// frame shares the next one's offset: PADDING and widths aren't copied
// onto another frame's pieces.
func TestInitialRuleSplitEmptyFrame(t *testing.T) {
	ch := testClientHello(300)
	frames := append(cryptoFrame(0, nil), cryptoFrame(0, ch)...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	spec := iniSpec(iniRule("", `[{"pad":{"lead":50}},{"encode":{"field":"crypto.offset","width":4}},{"split":{"field":"crypto","pieces":4}}]`))
	got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt)))
	if len(got) != 4 || len(got[0].data) != 0 {
		t.Fatalf("%d frames, the first with %d bytes", len(got), len(got[0].data))
	}
	pad := 0
	for _, f := range got {
		pad += f.pad
		if f.ow != 4 {
			t.Fatalf("offset width %d", f.ow)
		}
	}
	if pad != 50 || got[0].pad != 50 {
		t.Fatalf("%d PADDING bytes placed, %d first", pad, got[0].pad)
	}
}

// Rules start from the Initial as QUIC wrote it: a tree that changes
// nothing sends the same bytes, PADDING placement and varint widths
// included, and a split's pieces keep their frame's widths.
func TestInitialRuleKeepsQUICLayout(t *testing.T) {
	ch := testClientHello(300)
	wide := appendVarintWidth([]byte{0x06}, 0, 4)
	wide = appendVarintWidth(wide, len(ch), 4)
	wide = append(wide, ch...)
	frames := append(make([]byte, 20), wide...) // 20 PADDING bytes first
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	for _, do := range []string{
		`[]`,
		`[{"reorder":{"field":"frames","order":"keep"}}]`,
		`[{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"reorder":{"field":"crypto","order":"reverse"}}]}]}]`,
	} {
		if got := encodeOne(t, clientFlow(t, iniSpec(iniRule("", do)), 1), pkt); !bytes.Equal(got, pkt) {
			t.Errorf("%s changed the Initial", do)
		}
	}
	got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`)), 1), pkt)))
	if len(got) != 3 || got[0].pad != 20 {
		t.Fatalf("%d frames, %d PADDING bytes first", len(got), got[0].pad)
	}
	for _, f := range got {
		if f.ow != 4 || f.lw != 4 {
			t.Fatalf("a piece has widths %d/%d, not its frame's 4/4", f.ow, f.lw)
		}
	}
}

// PADDING QUIC wrote isn't bound by capInitialPad: a run longer than it is
// carried through, unchanged or alongside a step.
func TestInitialRuleLongQUICPadding(t *testing.T) {
	frames := append(make([]byte, 1100), 0x01)
	frames = append(frames, cryptoFrame(0, testClientHello(40))...)
	pkt := buildInitial(t, quicVersion1, frames, 1252)
	if got := encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[]`)), 1), pkt); !bytes.Equal(got, pkt) {
		t.Fatal("an empty tree changed the Initial")
	}
	got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[{"insert":{"frame":"ping","at":"end"}}]`)), 1), pkt)))
	if len(got) != 3 || got[0].pad <= capInitialPad {
		t.Fatalf("%d frames, %d PADDING bytes first", len(got), got[0].pad)
	}
}

// split needs CRYPTO data: on an Initial with none, the whole tree is left
// out, PING and all.
func TestInitialRuleSplitNeedsCrypto(t *testing.T) {
	pkt := buildInitial(t, quicVersion1, []byte{0x01}, 1252)
	spec := iniSpec(iniRule("", `[{"insert":{"frame":"ping","at":"start"}},{"split":{"field":"crypto","pieces":3}}]`))
	if got := encodeOne(t, clientFlow(t, spec, 1), pkt); !bytes.Equal(got, pkt) {
		t.Fatal("a tree whose split had no CRYPTO data still applied")
	}
}

// initial's split_sni keeps its bytes when the name is already cut between
// two frames: a cut on their boundary still adds an empty frame there, as
// before rules existed. Only rules skip it.
func TestInitialSplitSNIBoundaryUnchanged(t *testing.T) {
	ch := testClientHello(300)
	at := bytes.Index(ch, []byte(testSNI)) + len(testSNI)/2
	pkt := buildInitial(t, quicVersion1, append(cryptoFrame(0, ch[:at]), cryptoFrame(at, ch[at:])...), 1252)
	const spec = `{"shaping": 1, "initial": {"crypto": {"pieces": 2, "split_sni": true}}}`
	for seed := byte(0); seed < 255; seed++ {
		for _, f := range openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, seed), pkt)) {
			if f.kind == 0x06 && len(f.data) == 0 {
				return
			}
		}
	}
	t.Fatal("initial's split_sni no longer cuts on the boundary: its bytes changed")
}

func TestInitialRuleChoose(t *testing.T) {
	spec := iniSpec(iniRule("", `[{"choose":[
		{"weight":1,"do":[{"split":{"field":"crypto","pieces":2}}]},
		{"weight":3,"do":[{"split":{"field":"crypto","pieces":4}}]}]}]`))
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	seen := map[int]int{}
	for seed := byte(0); seed < 200; seed++ {
		seen[countKind(openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, seed), pkt)), 0x06)]++
	}
	if len(seen) != 2 || seen[4] < 2*seen[2] {
		t.Fatalf("choose outcomes %v", seen)
	}
}

// Datagram rules see the rewritten Initial (§17.2 item 2).
func TestInitialRuleThenDatagramRule(t *testing.T) {
	spec := iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`),
		`{"on":{`+dgOut+`,"where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":{"random":{}}}},{"duplicate":{}}]}`)
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	var b Batch
	if err := clientFlow(t, spec, 1).Encode(&b, pkt, 1); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 3 || len(b.At(0).B) != 40 || !bytes.Equal(b.At(1).B, b.At(2).B) {
		t.Fatalf("%d datagrams", b.Len())
	}
	if n := countKind(openInitial(t, quicVersion1, b.At(1).B), 0x06); n != 3 {
		t.Fatalf("the datagram rule saw %d CRYPTO frames", n)
	}
}

// An unsent batch undoes the Initial count, so nth matches the retry.
func TestInitialRuleUndo(t *testing.T) {
	f := clientFlow(t, iniSpec(iniRule(`{"nth":1}`, `[{"split":{"field":"crypto","pieces":3}}]`)), 1)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(300)), 1252)
	encodeOne(t, f, pkt)
	f.unsent()
	if n := countKind(openInitial(t, quicVersion1, encodeOne(t, f, pkt)), 0x06); n != 3 || f.initials != 1 {
		t.Fatalf("retry: %d CRYPTO frames, %d Initials counted", n, f.initials)
	}
}

// Short-header packets, nearly all of them, return after one byte test.
// Initials derive their keys, which allocates, as initial's rewrite does.
func TestInitialRuleShortHeaderAllocs(t *testing.T) {
	f := clientFlow(t, iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`)), 1)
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
