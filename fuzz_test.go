package glamour

import "testing"

// FuzzCompile: arbitrary JSON never panics the parser or compiler, and
// whatever compiles respects the built-in caps and round-trips.
func FuzzCompile(f *testing.F) {
	for _, n := range BuiltinNames() {
		b, _ := BuiltinJSON(n)
		f.Add(b)
	}
	f.Add([]byte(`{"shaping":1}`))
	f.Add([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":[1,3]},"p":50},"do":[{"inject":{"count":2,"size":"match_next","content":{"random":{}}}},{"choose":[{"weight":1,"do":[{"drop":{}}]},{"weight":2,"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":5}}]]}]}]}]},{"on":{"periodic_ms":1000,"while_active_ms":2000},"do":[{"inject":{"size":30,"content":{"random":{}}}}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := CompileJSON(b, CompileOptions{})
		if err != nil {
			return
		}
		if p.MaxOverhead() > capOverhead || len(p.preludes) > capPreludeRules || len(p.layers) > capStages {
			t.Fatalf("compiled program exceeds caps: overhead %d", p.MaxOverhead())
		}
		for _, pr := range p.preludes {
			if pr.count.hi > capPreludePerTrigger {
				t.Fatal("prelude count over cap")
			}
		}
		if len(p.rules) > capRules {
			t.Fatalf("%d rules", len(p.rules))
		}
		for _, r := range p.rules {
			if r.maxInjected > capPreludePerTrigger || r.maxBlockMS > capGapMS {
				t.Fatalf("rule bound over cap: %d injected, %d ms", r.maxInjected, r.maxBlockMS)
			}
		}
		key := testKey
		if p.kdf == "raw" && p.cipher != nil && p.cipher.kind == cipherBlake2bXor {
			key = []byte("salamander password")
		}
		pr := newPairKey(t, p, key)
		if pr == nil {
			return
		}
		for _, pkt := range [][]byte{quicInitial(1200), shortHeader(300, 3)} {
			got, dgs := pr.send(t, pkt)
			for _, d := range dgs {
				if len(d.B) > capWire {
					t.Fatalf("wire datagram of %d bytes", len(d.B))
				}
			}
			if !p.HasFraming() {
				continue
			}
			// Rules may drop or copy the packet, but never change it.
			if len(p.rules) == 0 && len(got) != 1 {
				t.Fatalf("round trip failed (%d payloads)", len(got))
			}
			for _, g := range got {
				if string(g) != string(pkt) {
					t.Fatal("round trip changed the packet")
				}
			}
		}
	})
}

func newPairKey(t *testing.T, p *Program, key []byte) *pair {
	clk := &fakeClock{t: 1e9}
	_, cc := (&Env{Clock: clk.now}).clock()
	c, err := p.newFlow(Env{Key: key, Seed: seed(1), Role: RoleClient}, cc, true)
	if err != nil {
		return nil
	}
	s, err := p.newFlow(Env{Key: key, Seed: seed(2), Role: RoleServer}, cc, true)
	if err != nil {
		return nil
	}
	return &pair{p: p, c: c, s: s, clk: clk}
}

// FuzzDecode: arbitrary datagrams never panic a server flow of any spec.
func FuzzDecode(f *testing.F) {
	f.Add(uint8(0), []byte{})
	f.Add(uint8(1), make([]byte, 20))
	f.Add(uint8(2), quicInitial(1200))
	names := BuiltinNames()
	var progs []*Program
	for _, n := range names {
		progs = append(progs, mustBuiltin(f, n))
	}
	f.Fuzz(func(t *testing.T, which uint8, d []byte) {
		p := progs[int(which)%len(progs)]
		pr := newPair(t, p)
		for i := 0; i < 2; i++ {
			pr.s.Decode(append([]byte(nil), d...), pr.clk.now())
			pr.c.Decode(append([]byte(nil), d...), pr.clk.now())
		}
	})
}
