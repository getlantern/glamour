package glamour

import (
	"encoding/json"
	"strings"
	"testing"
)

// withInjects is a built-in spec with preludes and rules swapped for these.
func withInjects(t *testing.T, name, prelude, rules string) error {
	t.Helper()
	b, err := BuiltinJSON(name)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "prelude")
	delete(m, "rules")
	delete(m, "expect")
	if prelude != "" {
		m["prelude"] = json.RawMessage(prelude)
	}
	if rules != "" {
		m["rules"] = json.RawMessage(rules)
	}
	js, _ := json.Marshal(m)
	_, err = CompileJSON(js, CompileOptions{})
	return err
}

// A framed server never passes a prelude or inject to QUIC (§17.2 item 6):
// the compiler refuses an engine framing that can't tell one from framed
// data.
func TestInjectsRefusedByFraming(t *testing.T) {
	random := func(size string, set string) string {
		return `[{"when":"flow_start","size":` + size + `,"content":{"random":{}}` + set + `}]`
	}
	inject := func(set string) string {
		return `[{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":{"random":{}}` + set + `}}]}]`
	}
	for _, c := range []struct {
		name, base, prelude, rules, want string
	}{
		// The fuzzer's case: a length-only framing parses a STUN request.
		{"length-only framing", "", "", "", "can't prove the server refuses this stun_binding_request content"},
		// webrtc-dtls's header starts with the const content type 23.
		{"random against a const header", "webrtc-dtls", random(`{"uniform":[20,60]}`, ""), "", "can't prove the server refuses this random content"},
		{"STUN against a const header", "webrtc-dtls", `[{"when":"flow_start","content":{"stun_binding_request":{}}}]`, "", ""},
		{"a set edit contradicting it", "webrtc-dtls", random(`{"uniform":[20,60]}`, `,"set":[{"byte":0,"and":0}]`), "", ""},
		{"shorter than the header", "webrtc-dtls", random(`{"uniform":[1,12]}`, ""), "", ""},
		// A per-flow size is fixed within a flow but not across them: a
		// length byte that equals 23 in some flow can't be proven otherwise.
		{"a per-flow length", "webrtc-dtls", `[{"when":"flow_start","size":{"uniform":[20,60],"resample":"per_flow"},
			"content":{"template":[{"name":"l","bytes":1,"kind":"length","of":"datagram"}]}}]`, "", "can't prove the server refuses this template content"},
		{"a rule's random inject", "webrtc-dtls", "", inject(""), "a rule's inject"},
		{"a rule's inject it contradicts", "webrtc-dtls", "", inject(`,"set":[{"byte":0,"or":255}]`), ""},
		// utp-bt's first byte holds the message type (data 0, state 2,
		// syn 4) over a const version of 1; these headers match its other
		// const fields (ext 0, wnd 1 MiB), so only the type can refuse them.
		{"no message has the type", "utp-bt", `[{"when":"flow_start","content":{"hex":"f1000000000000000000000000100000000000000000"}}]`, "", ""},
		{"a data message's type", "utp-bt", `[{"when":"flow_start","content":{"hex":"01000000000000000000000000100000000000000000"}}]`, "", "can't prove the server refuses this hex content"},
		// A tag refuses every datagram it didn't sign.
		{"a tagged framing", "h3-tagged", random(`{"uniform":[20,60]}`, ""), "", ""},
		// Only glamour's server parses an engine framing; a stock one runs
		// salamander.
		{"a stock-compatible framing", "salamander-compat", random(`{"uniform":[20,60]}`, ""), "", ""},
	} {
		var err error
		if c.base == "" {
			_, err = CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":"flow_start","content":{"stun_binding_request":{}}}],
				"framing":{"stages":[{"pad":{"wire_size":{"choice":[[0,1],[0,1]]},"length_field":"pad_len"},"header":[{"name":"pad_len","bytes":1,"kind":"length","of":"padding"}]}]}}`), CompileOptions{})
		} else {
			err = withInjects(t, c.base, c.prelude, c.rules)
		}
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

// Under conn_id the responder adopts a connection from its data, which
// every connection sends; a control message may be lost or never sent.
func TestAdoptOnData(t *testing.T) {
	spec := func(adopt string) string {
		return `{"shaping":1,"framing":{"stages":[{"header":[{"name":"type","bits":4,"kind":"message"},{"name":"cid","bits":4,"kind":"conn_id"}],
			"messages":{"data":{"value":0,"payload":true},"hello":{"value":1}},"conn_id":{"initiator_recv":"random","send":"recv"},
			"handshake":{"adopt_on":"` + adopt + `"}}]}}`
	}
	if _, err := CompileJSON([]byte(spec("hello")), CompileOptions{}); err == nil || !strings.Contains(err.Error(), `adopt_on: "hello" is a control message`) {
		t.Fatalf("got %v", err)
	}
	if _, err := CompileJSON([]byte(spec("data")), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
}

// Message names are keys like any other: lowercase snake_case, so a message
// can't be named "" or hide case-folded duplicates under its name.
func TestMessageNames(t *testing.T) {
	for _, js := range []string{
		`{"shaping":1,"framing":{"stages":[{"header":[{"name":"t","bits":8,"kind":"message"}],"messages":{"Data":{"value":0,"payload":true}}}]}}`,
		`{"shaping":1,"framing":{"stages":[{"header":[{"name":"t","bits":8,"kind":"message"}],"messages":{"":{"value":0,"payload":true}}}]}}`,
		`{"shaping":1,"framing":{"stages":[{"header":[{"name":"t","bits":8,"kind":"message"}],"messages":{"messages":{"value":0,"Value":1,"payload":true}}}]}}`,
	} {
		if _, err := Parse([]byte(js)); err == nil || !strings.Contains(err.Error(), "snake_case") {
			t.Errorf("%s: got %v", js, err)
		}
	}
	s := &Spec{Shaping: 1, Framing: &FramingSpec{Stages: []StageSpec{{
		Header:   []FieldSpec{{Name: "t", Bits: 8, Kind: "message"}},
		Messages: map[string]MessageSpec{"Data": {Value: 0, Payload: true}},
	}}}}
	if _, err := Compile(s, CompileOptions{}); err == nil || !strings.Contains(err.Error(), "lowercase snake_case") {
		t.Fatalf("a spec built in Go: got %v", err)
	}
}

// Bits the clock, the datagram's size or the key set are never taken as
// fixed, however a flow happens to draw them: these specs leak some
// fraction of their preludes and are refused.
func TestInjectsRefusedOnlyByFixedBits(t *testing.T) {
	// A framing whose first two bytes must be 0x0100, then any 6.
	constHdr := `"framing":{"stages":[{"header":[{"name":"c","bytes":2,"kind":"const","value":256},{"name":"r","bytes":6,"kind":"random"}]}]}`
	for name, js := range map[string]string{
		"little-endian message field": `{"shaping":1,"prelude":[{"when":"flow_start","content":{"hex":"010000000000"}}],
			"framing":{"stages":[{"header":[{"name":"t","bytes":2,"kind":"message","le":true},{"name":"r","bytes":2,"kind":"random"}],
			"messages":{"data":{"value":1,"payload":true},"ctl":{"value":2}}}]}}`,
		"ms timestamp": `{"shaping":1,"prelude":[{"when":"flow_start","size":20,"content":{"template":[{"name":"ts","bytes":2,"kind":"timestamp","unit":"ms","epoch":"unix"}]}}],` + constHdr + `}`,
		"utp_syn timestamp": `{"shaping":1,"prelude":[{"when":"flow_start","content":{"utp_syn":{}}}],
			"framing":{"stages":[{"header":[{"name":"r","bytes":7,"kind":"random"},{"name":"c","bytes":1,"kind":"const","value":7}]}]}}`,
		"match_next length": `{"shaping":1,"prelude":[{"when":"client_hello","size":"match_next","size_fallback":40,
			"content":{"template":[{"name":"l","bytes":2,"kind":"length","of":"datagram"}]}}],` + constHdr + `}`,
		"rare size": `{"shaping":1,"prelude":[{"when":"flow_start","size":{"choice":[[40,1000],[256,1]]},
			"content":{"template":[{"name":"l","bytes":2,"kind":"length","of":"datagram"}]}}],` + constHdr + `}`,
		"tag": `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"t"},"prelude":[{"when":"flow_start","size":20,
			"content":{"template":[{"name":"t","bytes":4,"kind":"tag"},{"name":"c","bytes":4,"kind":"const","value":7}]}}],` + constHdr + `}`,
	} {
		_, err := CompileJSON([]byte(js), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), "can't prove the server refuses this") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// What does fix bits still proves: a set edit, hex, and a kind's own
	// layout, here STUN's magic cookie against a zero const.
	for name, js := range map[string]string{
		"STUN's cookie": `{"shaping":1,"prelude":[{"when":"flow_start","content":{"stun_binding_request":{}}}],
			"framing":{"stages":[{"header":[{"name":"r","bytes":4,"kind":"random"},{"name":"c","bytes":4,"kind":"const","value":0}]}]}}`,
		"set edit": `{"shaping":1,"prelude":[{"when":"flow_start","size":20,"content":{"random":{}},"set":[{"byte":0,"and":0,"or":2}]}],` + constHdr + `}`,
		"hex":      `{"shaping":1,"prelude":[{"when":"flow_start","content":{"hex":"02000000000000000000"}}],` + constHdr + `}`,
	} {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every bit fixedBits says a content kind fixes holds on the wire, through
// the real build path, with the clock, the datagram's size and every draw
// varied, and with and, or and xor edits.
func TestFixedBitsHold(t *testing.T) {
	edits := `,"set":[{"byte":0,"xor":90},{"byte":1,"and":15,"or":64},{"byte":3,"or":1,"xor":3},{"byte":6,"and":0,"xor":255}]`
	for _, c := range []string{
		`"size":{"uniform":[8,64]},"content":{"random":{}}`,
		`"content":{"hex":"0x0102030405060708"}`,
		`"size":{"uniform":[16,2048]},"content":{"template":[{"name":"a","bits":3,"kind":"const","value":5},{"name":"b","bits":5,"kind":"random"},
			{"name":"ts","bytes":2,"kind":"timestamp","unit":"us"},{"name":"c","bytes":2,"kind":"const","value":4660},{"name":"l","bytes":2,"kind":"length","of":"datagram"}]}`,
		`"size":{"uniform":[60,2048]},"content":{"quic_invalid_initial":{"version":"reserved_random","dcid_len":8,"scid_len":3}}`,
		`"size":{"uniform":[60,2048]},"content":{"quic_invalid_initial":{"version":"draft_random","dcid_len":0,"scid_len":20}}`,
		`"size":{"uniform":[60,2048]},"content":{"quic_invalid_initial":{"version":"0x6b3343cf","dcid_len":4,"scid_len":4}}`,
		`"content":{"dns_query":{"names":["a.example"],"qtype":"TXT"}}`,
		`"content":{"dns_query":{"names":["a.example","bb.example"]}}`,
		`"content":{"stun_binding_request":{}}`,
		// match_next sizes to the datagram after it, anywhere up to the
		// wire cap.
		`"size":"match_next","size_fallback":40,"content":{"template":[{"name":"l","bytes":2,"kind":"length","of":"datagram"},{"name":"c","bytes":1,"kind":"const","value":9}]}`,
		`"size":"match_next","content":{"quic_invalid_initial":{"version":"reserved_random","dcid_len":8,"scid_len":8}}`,
		`"content":{"utp_syn":{}}`,
	} {
		for _, set := range []string{"", edits} {
			js := `{"shaping":1,"prelude":[{"when":"flow_start",` + c + set + `}]}`
			p := compileSpec(t, js)
			pr := p.preludes[0]
			const n = 64
			ones, zeros := pr.fixedBits(n)
			for i := range ones {
				if ones[i]&zeros[i] != 0 {
					t.Fatalf("%s: byte %d both fixed 1 and fixed 0", js, i)
				}
			}
			f, err := p.newFlow(Env{Role: RoleClient}, clock{}, false)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, capWire*2)
			for i := range 2000 {
				var seed [32]byte
				seed[0], seed[1] = byte(i), byte(i>>8)
				f.rng.c.Seed(seed)
				p.initPeer(&f.peer, f.rng)
				// Only next's length matters; it sits past what generate writes.
				next := buf[capWire : capWire+1+int(f.rng.Uint64()%(capWire-1))]
				d := pr.generate(buf, f, next, int64(i)*7919*1e6+int64(i*i)*13)
				for j := range min(d, n) {
					if buf[j]&zeros[j] != 0 || ^buf[j]&ones[j] != 0 {
						t.Fatalf("%s: draw %d byte %d is %#02x, but fixedBits says ones %#02x zeros %#02x", js, i, j, buf[j], ones[j], zeros[j])
					}
				}
			}
		}
	}
}

// A framing's tag refuses every datagram but one: a template whose tag has
// the same offset and width hashes the same bytes under the same key and
// passes, so it must be refused another way.
func TestInjectsRefusedTaggedTemplates(t *testing.T) {
	spec := func(tag, extra string, rules bool) string {
		content := `{"template":[` + tag + `]}`
		injects := `"prelude":[{"when":"flow_start","size":40,"content":` + content + `}]`
		if rules {
			injects = `"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":` + content + `}}]}]`
		}
		return `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"x"},` + injects + `,
			"framing":{"stages":[{"header":[{"name":"t","bytes":4,"kind":"tag"}` + extra + `]}]}}`
	}
	for _, rules := range []bool{false, true} {
		for name, c := range map[string]struct {
			tag, extra string
			refused    bool
		}{
			"same offset and width": {`{"name":"pt","bytes":4,"kind":"tag"}`, ``, false},
			"same, with a const it contradicts": {`{"name":"pt","bytes":4,"kind":"tag"},{"name":"pc","bytes":1,"kind":"const","value":1}`,
				`,{"name":"c","bytes":1,"kind":"const","value":2}`, true},
			"another offset": {`{"name":"r","bytes":2,"kind":"random"},{"name":"pt","bytes":4,"kind":"tag"}`, ``, true},
			"another width":  {`{"name":"pt","bytes":8,"kind":"tag"}`, ``, true},
			"no tag at all":  {`{"name":"r","bytes":4,"kind":"random"}`, ``, true},
		} {
			_, err := CompileJSON([]byte(spec(c.tag, c.extra, rules)), CompileOptions{})
			switch {
			case c.refused && err != nil:
				t.Errorf("%s (rules %v): %v", name, rules, err)
			case !c.refused && (err == nil || !strings.Contains(err.Error(), "its tag sits where the framing's does")):
				t.Errorf("%s (rules %v): got %v", name, rules, err)
			}
		}
	}
	// What the check refuses really reaches QUIC without it, and what it
	// accepts doesn't: the server delivers only the real packet.
	for _, tag := range []string{`{"name":"r","bytes":2,"kind":"random"},{"name":"pt","bytes":4,"kind":"tag"}`, `{"name":"pt","bytes":8,"kind":"tag"}`} {
		p := compileSpec(t, spec(tag, ``, false))
		got, _ := newPair(t, p).send(t, quicInitial(1200))
		if len(got) != 1 || len(got[0]) != 1200 {
			t.Fatalf("%s: delivered %d payloads", tag, len(got))
		}
	}
}
