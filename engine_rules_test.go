package glamour

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	ackStep    = `{"insert":{"frame":"ack","largest":{"uniform":[65536,16777215]},"ranges":{"uniform":[0,2]}}}`
	decoyStep  = `{"insert":{"frame":"crypto","offset":{"uniform":[8192,12288]},"size":{"uniform":[1,8]},"fill":"zero"}}`
	tamperStep = `{"tamper":{"field":"header.reserved_bits","value":{"uniform":[1,3]}}}`
)

// Each engine form makes the spec engine class at level 4; a PING alone
// stays client_only at level 3, unless it uses a position level 4 added.
func TestEngineRulesLevelAndClass(t *testing.T) {
	for step, want := range map[string]Class{
		`{"insert":{"frame":"ping"}}`: ClientOnly,
		ackStep:                       Engine,
		decoyStep:                     Engine,
		tamperStep:                    Engine,
		`{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[` + tamperStep + `]}]}`: Engine,
		`{"insert":{"frame":"ping","at":"before_crypto"}}`:                         ClientOnly,
	} {
		p := compileSpec(t, iniSpec(iniRule("", `[`+step+`]`)))
		level := levelEngineRules
		if want == ClientOnly && !strings.Contains(step, "_crypto") {
			level = levelInitialRules
		}
		if p.Class() != want || p.Level() != level || p.normalizes() != (want == Engine) {
			t.Errorf("%s: %s at level %d", step, p.Class(), p.Level())
		}
	}
}

// A tree with every engine form, mixed with client_only steps, puts a fake
// ACK, a decoy past the ClientHello and reserved bits into the Initial; the
// server's normalizer turns it back into one a stock stack accepts.
func TestEngineRulesRoundTrip(t *testing.T) {
	ch := testClientHello(300)
	spec := iniSpec(iniRule("", `[`+ackStep+`,`+decoyStep+`,`+tamperStep+`,
		{"split":{"field":"crypto","pieces":3,"at":["tls.sni.middle"]}},{"reorder":{"field":"frames","order":"shuffle"}}]`))
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		for seed := byte(0); seed < 32; seed++ {
			pkt := buildInitial(t, version, cryptoFrame(0, ch), 1252)
			got := encodeOne(t, clientFlow(t, spec, seed), pkt)
			if len(got) != len(pkt) {
				t.Fatalf("length %d, want %d", len(got), len(pkt))
			}
			if firstByte(t, version, got)&0x0c == 0 {
				t.Fatal("no reserved bits")
			}
			var acks, decoys, pieces int
			for _, f := range openInitial(t, version, got) {
				switch {
				case f.kind == 0x02:
					if largest, _, _ := readVarint(f.data, 1); largest < fakeACKMin {
						t.Fatalf("fake ACK largest %d", largest)
					}
					acks++
				case f.kind == 0x06 && f.off >= decoyOffsetMin:
					if f.off < len(ch) || len(f.data) < 1 || len(f.data) > 8 || !bytes.Equal(f.data, make([]byte, len(f.data))) {
						t.Fatalf("decoy at %d with %d bytes", f.off, len(f.data))
					}
					decoys++
				case f.kind == 0x06:
					pieces++
				}
			}
			if acks != 1 || decoys != 1 || pieces < 3 {
				t.Fatalf("seed %d: %d ACKs, %d decoys, %d pieces", seed, acks, decoys, pieces)
			}
			var s initialState
			norm := append([]byte(nil), got...)
			if !s.normalize(norm) || firstByte(t, version, norm)&0x0c != 0 {
				t.Fatal("normalizer left engine operations")
			}
			nf := openInitial(t, version, norm)
			for _, f := range nf {
				if f.kind == 0x02 || f.kind == 0x06 && f.off >= decoyOffsetMin {
					t.Fatalf("frame %#x at %d survived normalization", f.kind, f.off)
				}
			}
			if !bytes.Equal(stream(t, nf), ch) {
				t.Fatal("CRYPTO stream changed")
			}
		}
	}
}

// A decoy is a filler: left out of an Initial without the ClientHello's
// header, or without room for it, while the rest of the tree applies.
func TestEngineRulesDecoyIsFiller(t *testing.T) {
	ch := testClientHello(300)
	decoys := func(got []byte) (n, pings int) {
		for _, f := range openInitial(t, quicVersion1, got) {
			switch {
			case f.kind == 0x06 && f.off >= decoyOffsetMin:
				n++
			case f.kind == 0x01:
				pings++
			}
		}
		return n, pings
	}
	big := `{"insert":{"frame":"crypto","offset":9000,"size":600}},{"insert":{"frame":"ping"}}`
	// A later Initial carries the ClientHello's tail, not its header.
	tail := buildInitial(t, quicVersion1, cryptoFrame(100, ch[100:]), 1252)
	if n, pings := decoys(encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+big+`]`)), 1), tail)); n != 0 || pings != 1 {
		t.Fatalf("without the header: %d decoys, %d PINGs", n, pings)
	}
	// Room for a 600-byte decoy, and none.
	roomy := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	if n, _ := decoys(encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+big+`]`)), 1), roomy)); n != 1 {
		t.Fatalf("with room: %d decoys", n)
	}
	full := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(1100)), 1252)
	if n, pings := decoys(encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+big+`]`)), 1), full)); n != 0 || pings != 1 {
		t.Fatalf("without room: %d decoys, %d PINGs", n, pings)
	}
}

// split cuts the real stream and leaves a decoy whole, wherever it sits.
func TestEngineRulesSplitSkipsDecoys(t *testing.T) {
	ch := testClientHello(300)
	spec := iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":40,"at":"after_crypto"}},{"split":{"field":"crypto","pieces":4}}]`))
	for seed := byte(0); seed < 16; seed++ {
		got := encodeOne(t, clientFlow(t, spec, seed), buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
		var decoy []iframe
		real := 0
		for _, f := range openInitial(t, quicVersion1, got) {
			if f.kind == 0x06 && f.off >= decoyOffsetMin {
				decoy = append(decoy, f)
			} else if f.kind == 0x06 {
				real++
			}
		}
		if len(decoy) != 1 || decoy[0].off != 9000 || len(decoy[0].data) != 40 || real != 4 {
			t.Fatalf("seed %d: decoys %v, %d real pieces", seed, len(decoy), real)
		}
	}
}

// tamper's ops fold into the reserved bits in step order.
func TestEngineRulesTamperOps(t *testing.T) {
	ch := testClientHello(300)
	for steps, want := range map[string]byte{
		`{"tamper":{"field":"header.reserved_bits","value":2}}`:                                                                  2,
		`{"tamper":{"field":"header.reserved_bits","value":1}},{"tamper":{"field":"header.reserved_bits","op":"or","value":2}}`:  3,
		`{"tamper":{"field":"header.reserved_bits","value":3}},{"tamper":{"field":"header.reserved_bits","op":"xor","value":1}}`: 2,
		`{"tamper":{"field":"header.reserved_bits","value":1}},{"tamper":{"field":"header.reserved_bits","op":"xor","value":1}}`: 0,
	} {
		got := encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+steps+`]`)), 1), buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
		if b := firstByte(t, quicVersion1, got) >> 2 & 3; b != want {
			t.Errorf("%s: reserved bits %d, want %d", steps, b, want)
		}
	}
}

// The server's PacketConn runs the normalizer for a spec whose engine
// operations are quic.initial rules, as it does for initial's.
func TestEngineRulesServerNormalizes(t *testing.T) {
	p := compileSpec(t, iniSpec(iniRule("", `[`+ackStep+`,`+decoyStep+`,`+tamperStep+`]`)))
	ch := testClientHello(300)
	got := encodeOne(t, clientFlow(t, iniSpec(iniRule("", `[`+ackStep+`,`+decoyStep+`,`+tamperStep+`]`)), 1),
		buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
	raw := listen(t)
	gpc, err := p.WrapPacketConn(raw, Env{Key: testKey, Role: RoleServer}, ServerLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(t, raw.LocalAddr()).Write(got); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, capWire)
	n, _, err := gpc.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	if gpc.Stats().InitialsNormalized.Load() != 1 || firstByte(t, quicVersion1, b[:n])&0x0c != 0 {
		t.Fatal("the server didn't normalize the Initial")
	}
	if !bytes.Equal(stream(t, openInitial(t, quicVersion1, b[:n])), ch) {
		t.Fatal("CRYPTO stream changed")
	}
}

// Explain names every engine form and position.
func TestEngineRulesExplain(t *testing.T) {
	p := compileSpec(t, iniSpec(iniRule("", `[`+ackStep+`,`+decoyStep+`,`+tamperStep+`,
		{"insert":{"frame":"crypto","offset":9000,"client_hello":{"sni":"a.example"},"at":"after_crypto"}},{"insert":{"frame":"ping","at":"before_crypto"}}]`)))
	e := p.Explain()
	for _, w := range []string{"insert a fake ACK, largest uniform[65536,16777215], uniform[0,2] more ranges, at start (engine)",
		"insert a decoy CRYPTO frame of uniform[1,8] zero bytes at offset uniform[8192,12288], before_crypto (engine)",
		"insert a decoy CRYPTO frame of a decoy ClientHello at offset 9000, after_crypto (engine)",
		"tamper header.reserved_bits: set uniform[1,3] (engine)", "insert 1 PINGs at before_crypto", "level:       glamour_v1.4"} {
		if !strings.Contains(e, w) {
			t.Errorf("Explain lacks %q:\n%s", w, e)
		}
	}
}

// Widths give way before a decoy does, but a decoy that doesn't fit even
// at minimal widths is left out with the widths it took restored: the
// rest of the tree, encode included, applies as drawn.
func TestEngineRulesDroppedDecoyKeepsWidths(t *testing.T) {
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	spec := iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}},{"encode":{"field":"crypto.offset","width":8}},
		{"insert":{"frame":"crypto","offset":9000,"size":1024}}]`))
	got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt)))
	n := 0
	for _, f := range got {
		if f.kind != 0x06 {
			continue
		}
		if f.off >= decoyOffsetMin {
			t.Fatal("a decoy too big for the room was sent")
		}
		if f.ow != 8 {
			t.Fatalf("offset width %d, not 8", f.ow)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("%d pieces", n)
	}
}

// A decoy goes past the ClientHello's end even when that is past 8192, so
// the normalizer, which strips only frames at or past it, still strips it.
func TestEngineRulesDecoyPastLongClientHello(t *testing.T) {
	ch := testClientHello(300)
	long := append([]byte(nil), ch...)
	long[1], long[2], long[3] = 0, 0x23, 0x28 // declares 9000 bytes after the header, so it ends at 9004
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, long), 1252)
	spec := iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":{"uniform":[8192,8500]},"size":4}}]`))
	for seed := byte(0); seed < 16; seed++ {
		got := encodeOne(t, clientFlow(t, spec, seed), pkt)
		var off int
		for _, f := range openInitial(t, quicVersion1, got) {
			if f.kind == 0x06 && f.off >= decoyOffsetMin {
				off = f.off
			}
		}
		if off < 9004 {
			t.Fatalf("seed %d: decoy at %d, inside the ClientHello", seed, off)
		}
		var s initialState
		if !s.normalize(got) || slices.ContainsFunc(openInitial(t, quicVersion1, got), func(f iframe) bool { return f.off >= decoyOffsetMin }) {
			t.Fatalf("seed %d: the normalizer kept the decoy", seed)
		}
	}
}

// Two decoys don't overlap, each keeps its own content, and when only one
// fits the latest is the one left out.
func TestEngineRulesTwoDecoys(t *testing.T) {
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	decoys := func(spec string) []iframe {
		var out []iframe
		for _, f := range openInitial(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt)) {
			if f.kind == 0x06 && f.off >= decoyOffsetMin {
				out = append(out, f)
			}
		}
		slices.SortFunc(out, func(a, b iframe) int { return a.off - b.off })
		return out
	}
	d := decoys(iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":40}},{"insert":{"frame":"crypto","offset":9000,"size":40}}]`)))
	if len(d) != 2 || d[0].off != 9000 || d[1].off != 9040 || bytes.Equal(d[0].data, d[1].data) {
		t.Fatalf("decoys at %v", d)
	}
	d = decoys(iniSpec(iniRule("", `[{"insert":{"frame":"crypto","offset":9000,"size":500,"fill":"zero"}},{"insert":{"frame":"crypto","offset":12000,"size":500}}]`)))
	if len(d) != 1 || d[0].off != 9000 {
		t.Fatalf("with room for one: %v", d)
	}
}

// A tamper sets the bits of the Initial it fires on, not the next one's.
func TestEngineRulesTamperDoesNotLeak(t *testing.T) {
	ch := testClientHello(300)
	f := clientFlow(t, iniSpec(iniRule(`{"nth":1}`, `[`+tamperStep+`]`), iniRule(`{"nth":2}`, `[{"insert":{"frame":"ping"}}]`)), 1)
	if b := firstByte(t, quicVersion1, encodeOne(t, f, buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))); b&0x0c == 0 {
		t.Fatal("the first Initial wasn't tampered")
	}
	if b := firstByte(t, quicVersion1, encodeOne(t, f, buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))); b&0x0c != 0 {
		t.Fatal("the tamper leaked into the next Initial")
	}
}

// A decoy that fits once widths shrink is kept, and the widths shrink,
// latest frame first, by no more than it needs.
func TestEngineRulesDecoyBeforeWidths(t *testing.T) {
	ch := testClientHello(300)
	pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
	widths := func(size int) (decoy bool, ws []int) {
		spec := iniSpec(iniRule("", fmt.Sprintf(`[{"split":{"field":"crypto","pieces":3}},{"encode":{"field":"crypto.offset","width":8}},
			{"insert":{"frame":"crypto","offset":9000,"size":%d,"fill":"zero","at":"after_crypto"}}]`, size)))
		got, _ := layout(t, openPlain(t, quicVersion1, encodeOne(t, clientFlow(t, spec, 1), pkt)))
		for _, f := range got {
			switch {
			case f.kind == 0x06 && f.off >= decoyOffsetMin:
				decoy = true
			case f.kind == 0x06:
				ws = append(ws, f.ow)
			}
		}
		return decoy, ws
	}
	// Find the largest decoy that still fits with full widths, then one
	// that fits only once some shrink.
	full := 0
	for size := 600; size <= 1024; size++ {
		d, ws := widths(size)
		if !d || slices.Min(ws) != 8 {
			full = size - 1
			break
		}
	}
	if full == 0 {
		t.Fatal("no decoy size made widths shrink")
	}
	d, ws := widths(full + 4)
	if !d || slices.Max(ws) != 8 || slices.Min(ws) == 8 || ws[0] != 8 {
		t.Fatalf("a %d-byte decoy: sent %v, widths %v", full+4, d, ws)
	}
}

// §17.2 item 3: a tree with engine steps that doesn't fit drops its
// client_only steps and keeps the engine ones, with the values the full
// tree drew, rather than leave the Initial as QUIC wrote it.
func TestEngineRulesFallback(t *testing.T) {
	ch := testClientHello(1200)
	spec := iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}},`+tamperStep+`,{"insert":{"frame":"ping","count":2}}]`))
	// With room the full tree applies; without, only the tamper does.
	roomy := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1400)
	tight := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 0)
	if len(tight) <= capPaddedNoDF {
		t.Fatalf("the tight Initial is %d bytes, so QUIC could grow it", len(tight))
	}
	shape := func(got []byte) (pieces, pings int, bits byte) {
		for _, f := range openInitial(t, quicVersion1, got) {
			switch f.kind {
			case 0x06:
				pieces++
			case 0x01:
				pings++
			}
		}
		return pieces, pings, firstByte(t, quicVersion1, got) >> 2 & 3
	}
	for seed := byte(0); seed < 32; seed++ {
		fp, fpings, full := shape(encodeOne(t, clientFlow(t, spec, seed), roomy))
		tp, tpings, fell := shape(encodeOne(t, clientFlow(t, spec, seed), tight))
		if fp != 3 || fpings != 2 || full == 0 {
			t.Fatalf("seed %d: with room, %d pieces, %d PINGs, bits %d", seed, fp, fpings, full)
		}
		if tp != 1 || tpings != 0 {
			t.Fatalf("seed %d: the fallback kept %d pieces and %d PINGs", seed, tp, tpings)
		}
		// The tamper is drawn after the split: the fallback reuses its value.
		if fell != full {
			t.Fatalf("seed %d: the fallback set bits %d, the full tree drew %d", seed, fell, full)
		}
	}
	// Without engine steps there is no fallback: the Initial goes out as
	// QUIC wrote it.
	plain := iniSpec(iniRule("", `[{"split":{"field":"crypto","pieces":3}}]`))
	if got := encodeOne(t, clientFlow(t, plain, 1), tight); !bytes.Equal(got, tight) {
		t.Fatal("a client_only tree that doesn't fit changed the Initial")
	}
}
