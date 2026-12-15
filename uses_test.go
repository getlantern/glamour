package glamour

import (
	"slices"
	"strings"
	"testing"
)

func vocabNames() map[string]bool {
	m := map[string]bool{}
	for _, e := range VocabEntries(LevelMax) {
		m[e.Name] = true
	}
	return m
}

// Each vocab entry's example lists the entry and its unit in Uses, on
// every unit it applies to, Uses lists only vocab names, and the examples
// together, with defs, use every entry.
func TestUsesCoversVocab(t *testing.T) {
	names := vocabNames()
	all := map[string]bool{}
	for _, e := range VocabEntries(LevelMax) {
		ex, ok := vocabExamples[e.Name]
		if !ok {
			continue
		}
		for _, u := range e.Units {
			js := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"vocab"},"rules":[` + ex(u) + `]}`
			p, err := CompileJSON([]byte(js), CompileOptions{})
			if err != nil {
				t.Fatalf("%s on %s: %v", e.Name, u, err)
			}
			got := p.Uses()
			if !slices.Contains(got, e.Name) || !slices.Contains(got, u) {
				t.Errorf("%s on %s: uses %v", e.Name, u, got)
			}
			if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
				t.Errorf("%s on %s: uses %v aren't sorted and distinct", e.Name, u, got)
			}
			for _, n := range got {
				if !names[n] {
					t.Errorf("%s on %s: %q is no vocab entry", e.Name, u, n)
				}
				all[n] = true
			}
		}
	}
	p, err := CompileJSON([]byte(`{"shaping":1,"defs":{"j":{"do":[{"drop":{}}]}},"rules":[{"on":{`+dgOut+`},"do":[{"use":"j"}]}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range p.Uses() {
		all[n] = true
	}
	for n := range names {
		if !all[n] {
			t.Errorf("no example uses %s", n)
		}
	}
}

func TestUses(t *testing.T) {
	for name, tc := range map[string]struct{ spec, want string }{
		"none":         {`{"shaping":1}`, ""},
		"framing only": {`{"shaping":1,"prelude":[{"when":"flow_start","size":20,"content":{"random":{}}}]}`, ""},
		"defs": {`{"shaping":1,"defs":{"j":{"params":{"n":30},"do":[{"inject":{"size":{"param":"n"},"content":{"random":{}}}}]}},
			"rules":[{"on":{` + dgOut + `,"where":{"after_idle_ms":100}},"do":[{"use":"j"}]}]}`,
			"after_idle_ms defs inject quic.datagram random"},
		"nested": {`{"shaping":1,"rules":[{"on":{` + dgOut + `,"p":30},"do":[{"duplicate":{},"branches":[[],
			[{"choose":[{"weight":1,"do":[{"drop":{}}]},{"weight":1,"do":[{"inject":{"at":"after","content":{"hex":"0x01"}}}]}]}]]}]}]}`,
			"choose drop duplicate hex inject p quic.datagram"},
		"decoy default position": {`{"shaping":1,"rules":[{"on":{` + iniOut + `},"do":[{"insert":{"frame":"crypto","offset":9000,"size":4}}]}]}`,
			"before_crypto crypto insert quic.initial"},
		"ack at start": {`{"shaping":1,"rules":[{"on":{` + iniOut + `},"do":[{"insert":{"frame":"ack","largest":70000,"at":"start"}}]}]}`,
			"ack insert quic.initial"},
		"low decoy": {`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"x"},"rules":[{"on":{` + iniOut + `},"do":[{"insert":{"frame":"crypto","offset":{"uniform":[0,9000]},"size":8,"at":"after_crypto"}}]}]}`,
			"after_crypto crypto insert low_decoy_offset quic.initial"},
		"dns": {`{"shaping":1,"rules":[{"on":{"unit":"dns.query","dir":"out"},"do":[{"insert":{"record":"opt"}},{"tamper":{"field":"header.arcount","value":2}},{"encode":{"field":"question.name","case":"random"}},{"pad":{"trail":3}}]}]}`,
			"dns.query encode header.dns insert opt pad question.name tamper"},
		"tls": {`{"shaping":1,"rules":[{"on":{` + tlsOut + `},"do":[{"split":{"field":"records","pieces":2,"at":["tls.sni.start"]}},{"segment":{"pieces":3,"at":["tls.extensions.start","tls.sni.middle"]}}]}]}`,
			"segment split tls.client_hello tls.extensions.start tls.sni.middle tls.sni.start"},
		"timer": {`{"shaping":1,"rules":[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"inject":{"content":{"stun_binding_request":{}}}}]}]}`,
			"inject periodic_ms stun_binding_request"},
	} {
		p, err := CompileJSON([]byte(tc.spec), CompileOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Join(p.Uses(), " "); got != tc.want {
			t.Errorf("%s: uses %q, want %q", name, got, tc.want)
		}
	}
}

// The builtins written as rules use what their rules say; the builtins as
// written use no rules.
func TestUsesBuiltinRules(t *testing.T) {
	want := map[string]string{
		"pre-initial-junk":    "flow_start inject quic.datagram random",
		"quicprelude-default": "client_hello inject quic.datagram quic_invalid_initial",
		"h3-tagged":           "flow_start inject quic.datagram template",
		"webrtc-dtls":         "flow_start inject periodic_ms quic.datagram stun_binding_request",
		"initial-split":       "insert ping quic.initial reorder split tls.sni.middle",
		"initial-decoy":       "ack before_crypto crypto insert quic.initial",
	}
	for name := range builtinRules {
		b, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Uses()) != 0 {
			t.Errorf("%s as written: uses %v", name, b.Uses())
		}
		r, err := asRules(t, name)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(r.Uses(), " "); got != want[name] {
			t.Errorf("%s: uses %q, want %q", name, got, want[name])
		}
	}
}

// ContentHashHex ignores the name and nothing else: an unnamed spec's is
// its HashHex.
func TestContentHash(t *testing.T) {
	compile := func(js string) *Program {
		t.Helper()
		p, err := CompileJSON([]byte(js), CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	rules := `"rules":[{"on":{` + dgOut + `},"do":[{"drop":{}}]}]`
	a, b, c := compile(`{"shaping":1,"name":"a",`+rules+`}`), compile(`{"shaping":1,"name":"b",`+rules+`}`), compile(`{"shaping":1,`+rules+`}`)
	if a.HashHex() == b.HashHex() {
		t.Fatal("the name doesn't change the hash")
	}
	if a.ContentHashHex() != b.ContentHashHex() || a.ContentHashHex() != c.ContentHashHex() || c.ContentHashHex() != c.HashHex() {
		t.Fatalf("content hashes %s %s %s, hash %s", a.ContentHashHex(), b.ContentHashHex(), c.ContentHashHex(), c.HashHex())
	}
	d := compile(`{"shaping":1,"name":"a","rules":[{"on":{` + dgOut + `,"p":50},"do":[{"drop":{}}]}]}`)
	if d.ContentHashHex() == a.ContentHashHex() {
		t.Fatal("different rules share a content hash")
	}
}
