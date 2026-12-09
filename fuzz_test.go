package glamour

import (
	"bytes"
	"testing"
)

// FuzzCompile: arbitrary JSON never panics the parser or compiler, and
// whatever compiles respects the built-in caps and round-trips.
func FuzzCompile(f *testing.F) {
	for _, n := range BuiltinNames() {
		b, _ := BuiltinJSON(n)
		f.Add(b)
	}
	f.Add([]byte(`{"shaping":1}`))
	f.Add([]byte(quicLikeFraming))
	f.Add([]byte(dnsFuzzSpecs[1]))
	// Tailed outermost headers: no prefix, a masked bit field and a rest
	// length, a varint payload length beside hex, a one-option choice.
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"f"},"framing":{"stages":[{"header":[{"name":"c","kind":"choice","options":["0x01","0x0203"]},{"name":"r","bytes":12,"kind":"random"}]}]}}`))
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"f"},"framing":{"stages":[{"header":[{"name":"a","bits":3,"kind":"const","value":4,"mask":6},{"name":"b","bits":5,"kind":"random"},{"name":"l","bytes":2,"kind":"length","of":"rest"},{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]},{"name":"k","bytes":1,"kind":"const","value":16,"mask":240},{"name":"r","bytes":16,"kind":"random"}]}]}}`))
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"f"},"framing":{"stages":[{"header":[{"name":"h","kind":"hex","hex":"0xcafe"},{"name":"l","bytes":2,"kind":"length","of":"payload","varint":true},{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0x99"]}]}]}}`))
	f.Add([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":[1,3]},"p":50},"do":[{"inject":{"count":2,"size":100,"content":{"random":{}}}},{"choose":[{"weight":1,"do":[{"drop":{}}]},{"weight":2,"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":5}}]]}]}]}]},{"on":{"periodic_ms":1000,"while_active_ms":2000},"do":[{"inject":{"size":30,"content":{"random":{}}}}]}]}`))
	f.Add([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello"},"p":80},"do":[{"split":{"field":"crypto","pieces":{"uniform":[2,5]},"at":["tls.sni.middle"]}},{"choose":[{"weight":1,"do":[{"reorder":{"field":"frames","order":"shuffle"}},{"insert":{"frame":"ping","count":{"uniform":[0,3]}}}]},{"weight":1,"do":[{"pad":{"lead":{"uniform":[0,300]},"between":7}},{"encode":{"field":"crypto.length","width":{"uniform":[1,8]}}}]}]}]}]}`))
	f.Add([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"split":{"field":"crypto","pieces":3,"at":["tls.sni.middle"]}},{"split":{"field":"crypto","pieces":2,"at":["tls.sni.middle"]}},{"insert":{"frame":"ping","count":4,"at":"end"}},{"reorder":{"field":"frames","order":"reverse"}}]}]}`))
	// A tagged prelude needs the key, so the Initial check builds its flow
	// with one.
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"fuzz"},"prelude":[{"when":"flow_start","size":40,"content":{"template":[{"name":"a","bytes":4,"kind":"random"},{"name":"t","bytes":8,"kind":"tag"}]}}],"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"split":{"field":"crypto","pieces":2}}]}]}`))
	f.Add([]byte(`{"shaping":1,"defs":{"cut":{"params":{"n":{"uniform":[2,4]},"lead":0},"do":[{"pad":{"lead":{"param":"lead"}}},{"split":{"field":"crypto","pieces":{"param":"n"},"at":["tls.sni.middle"]}}]},"junk":{"params":{"size":30},"do":[{"inject":{"size":{"param":"size"},"content":{"random":{}}}}]}},"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"choose":[{"weight":1,"do":[{"use":"cut","with":{"n":3}}]},{"weight":1,"do":[{"use":"cut","with":{"lead":{"uniform":[1,40]}}}]}]}]},{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":3}},"do":[{"use":"junk"}]}]}`))
	f.Add([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello"}},"do":[{"insert":{"frame":"ack","largest":{"uniform":[65536,16777215]},"ranges":{"uniform":[0,2]},"at":"start"}},{"insert":{"frame":"crypto","offset":{"uniform":[8192,12288]},"size":{"uniform":[1,8]},"fill":"zero","at":"before_crypto"}},{"insert":{"frame":"crypto","offset":9000,"client_hello":{"sni":"allowed.example"},"at":"after_crypto"}},{"tamper":{"field":"header.reserved_bits","op":"xor","value":{"uniform":[1,3]}}},{"split":{"field":"crypto","pieces":2}}]}]}`))
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"low"},"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"insert":{"frame":"crypto","offset":{"uniform":[0,4096]},"size":{"uniform":[8,16]}}},{"split":{"field":"crypto","pieces":2}}]}]}`))
	f.Add([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"low"},"initial":{"decoy":[{"offset":0,"size":8},{"offset":{"uniform":[0,600]},"client_hello":{"sni":"a.example"}}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := CompileJSON(b, CompileOptions{})
		if err != nil {
			return
		}
		// A def's computed size is its expansion's, exactly.
		if s, err := Parse(b); err == nil {
			for name, d := range s.Defs {
				sz, err := sizeDef(d)
				got, _ := jsonSize((&expander{}).substitute(d, nil))
				if err != nil || sz.body != got {
					t.Fatalf("defs.%s: sized %d, expands to %d bytes (%v)", name, sz.body, got, err)
				}
			}
		}
		// The canonical JSON is what clients must be sent: expanded, and
		// the same program again.
		c, err := CompileJSON(p.CanonicalJSON(), CompileOptions{})
		if err != nil || c.Hash() != p.Hash() || c.Level() != p.Level() {
			t.Fatalf("canonical JSON recompiles to %v: %s", err, p.CanonicalJSON())
		}
		if p.MaxOverhead() > capOverhead || len(p.preludes) > capPreludeRules || len(p.layers) > capStages {
			t.Fatalf("compiled program exceeds caps: overhead %d", p.MaxOverhead())
		}
		for _, pr := range p.preludes {
			if pr.count.hi > capPreludePerTrigger {
				t.Fatal("prelude count over cap")
			}
		}
		if len(p.rules)+len(p.initRules) > capRules || p.initialGrowth() > capInitialGrowth {
			t.Fatalf("%d rules, Initial growth %d", len(p.rules)+len(p.initRules), p.initialGrowth())
		}
		if (len(p.initRules) > 0 || p.init != nil) && len(p.rules) == 0 {
			// initial and quic.initial rules rearrange how CRYPTO frames
			// carry the ClientHello, never the ClientHello itself, and grow the
			// packet by no more than QUIC was asked to leave. Datagram
			// rules could drop the Initial or send units after it, so
			// only specs without them are checked here.
			ch := testClientHello(300)
			// One CRYPTO frame, and three out of order with a PING among
			// them, as a scrambling stack writes.
			multi := append(cryptoFrame(200, ch[200:]), 0x01)
			multi = append(multi, cryptoFrame(0, ch[:90])...)
			multi = append(multi, cryptoFrame(90, ch[90:200])...)
			for _, c := range []struct {
				frames []byte
				size   int
			}{{cryptoFrame(0, ch), 0}, {cryptoFrame(0, ch), 1252}, {multi, 0}, {multi, 1252}} {
				pkt := buildInitial(t, quicVersion1, c.frames, c.size)
				var s [32]byte
				c, err := p.newFlow(Env{Key: testKey, Role: RoleClient, Seed: &s}, clock{}, false)
				if err != nil {
					t.Fatal(err)
				}
				var out Batch
				if err := c.Encode(&out, pkt, 1); err != nil {
					t.Fatal(err)
				}
				d := out.At(out.Len() - 1).B
				if len(d) > max(len(pkt), min(len(pkt)+p.initialGrowth(), capPaddedNoDF)) {
					t.Fatalf("Initial grew from %d to %d bytes", len(pkt), len(d))
				}
				// The server sees an engine spec's Initial after its
				// normalizer, which must undo every engine operation.
				if p.normalizes() {
					// With the spec's keys, which check a low decoy's tag.
					var n initialState
					if p.needsKey {
						n.tagK, _ = p.deriveKeys(testKey)
					}
					d = append([]byte(nil), d...)
					n.normalize(d)
					if firstByte(t, quicVersion1, d)&0x0c != 0 {
						t.Fatal("reserved bits survived the normalizer")
					}
					for _, fr := range openInitial(t, quicVersion1, d) {
						if fr.kind == 0x06 && fr.off >= len(ch) {
							t.Fatalf("a decoy at %d survived the normalizer", fr.off)
						}
						if fr.kind == 0x02 {
							if largest, _, _ := readVarint(fr.data, 1); largest >= fakeACKMin {
								t.Fatal("a fake ACK survived the normalizer")
							}
						}
					}
				}
				if !bytes.Equal(stream(t, openInitial(t, quicVersion1, d)), ch) {
					t.Fatal("CRYPTO stream changed")
				}
			}
		}
		for _, r := range p.rules {
			if r.maxInjected > capPreludePerTrigger || r.maxBlockMS > capGapMS {
				t.Fatalf("rule bound over cap: %d injected, %d ms", r.maxInjected, r.maxBlockMS)
			}
		}
		_ = p.Explain() // it must describe whatever compiles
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
	// A header with a tail, whose parse reads it after the tag.
	tailed, err := CompileJSON([]byte(quicLikeFraming), CompileOptions{})
	if err != nil {
		f.Fatal(err)
	}
	progs = append(progs, tailed)
	f.Fuzz(func(t *testing.T, which uint8, d []byte) {
		p := progs[int(which)%len(progs)]
		pr := newPair(t, p)
		for i := 0; i < 2; i++ {
			pr.s.Decode(append([]byte(nil), d...), pr.clk.now())
			pr.c.Decode(append([]byte(nil), d...), pr.clk.now())
		}
	})
}
