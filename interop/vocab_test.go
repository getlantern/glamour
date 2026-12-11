package interop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/getlantern/glamour"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var vocabSchemas = sync.OnceValues(func() (map[int]*jsonschema.Schema, error) {
	out := map[int]*jsonschema.Schema{}
	for level := 2; level <= glamour.LevelMax; level++ {
		b, err := glamour.Vocab(level)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		c := jsonschema.NewCompiler()
		url := fmt.Sprintf("vocab-%d.json", level)
		if err := c.AddResource(url, doc); err != nil {
			return nil, err
		}
		// Compile checks the schema against the 2020-12 metaschema.
		if out[level], err = c.Compile(url); err != nil {
			return nil, fmt.Errorf("level %d: %w", level, err)
		}
	}
	return out, nil
})

// vocabSeeds use every entry of the vocabulary, and the spellings Compile
// accepts that a schema could miss.
var vocabSeeds = []string{
	`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true,"nth":[1,3]},"p":{"uniform":[10,90],"resample":"per_flow"}},
	  "do":[{"inject":{"at":"","count":{"choice":[[1,3],[2,1]]},"gap_ms":{"normal":{"mean":5,"sd":2,"min":0,"max":20}},"size":"match_next","size_fallback":1200,
	         "content":{"quic_invalid_initial":{"version":"0x0000000a1","dcid_len":8,"scid_len":0}}}},
	        {"choose":[{"weight":1,"do":[]},{"weight":3,"do":[{"duplicate":{},"branches":[null,[{"delay":{"ms":{"uniform":[1,5]}}}]]}]}]}]}]}`,
	`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"vocab"},"rules":[
	  {"on":{"unit":"quic.datagram","dir":"out","where":{"client_hello":true,"every_packets":{"uniform":[2,9]},"after_idle_ms":300}},
	   "do":[{"inject":{"at":"after","size":48,"content":{"template":[{"name":"f","bits":2,"kind":"const","value":3},{"name":"r","bits":6,"kind":"random"},
	          {"name":"ts","bytes":4,"le":true,"kind":"timestamp","unit":"ms","epoch":"unix"},{"name":"l","bytes":2,"kind":"length","of":"datagram","adjust":-2},
	          {"name":"t","bytes":8,"kind":"tag"}]}}},
	         {"inject":{"content":{"hex":"0xdeadbeef"},"set":[{"byte":0,"or":128,"xor":1}]}},
	         {"inject":{"content":{"dns_query":{"names":["a.example","b.example"],"qtype":"AAAA"}}}},
	         {"inject":{"content":{"dns_query":{"names":["c.example"],"qtype":16}}}}]},
	  {"on":{"periodic_ms":{"uniform":[1000,5000]},"while_active_ms":60000,"p":75},
	   "do":[{"inject":{"count":2,"gap_ms":10,"content":{"stun_binding_request":{}}}},{"inject":{"content":{"utp_syn":{}}}}]}]}`,
	`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello","nth":1},"p":90},
	  "do":[{"pad":{"lead":{"uniform":[0,40]}}},{"split":{"field":"crypto","pieces":{"uniform":[2,5]},"at":["tls.sni.middle"]}},
	        {"encode":{"field":"crypto.offset","width":{"choice":[[1,1],[4,1]]}}},
	        {"choose":[{"weight":1,"do":[{"reorder":{"field":"frames","order":"shuffle"}},{"insert":{"frame":"ping","count":2,"at":""}}]},
	                   {"weight":1,"do":[{"reorder":{"field":"crypto","order":"keep"}},{"pad":{"between":3}}]}]}]}]}`,
	`{"shaping":1,"defs":{
	   "cut":{"params":{"n":{"uniform":[2,4]},"lead":0},"do":[{"pad":{"lead":{"param":"lead"}}},{"split":{"field":"crypto","pieces":{"param":"n"},"at":["tls.sni.middle"]}}]},
	   "junk":{"params":{"size":30},"do":[{"inject":{"size":{"param":"size"},"content":{"random":{}}}},{"choose":[{"weight":1,"do":[{"drop":{}}]},{"weight":1,"do":[]}]}]}},
	  "rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"use":"cut","with":{"n":3}}]},
	           {"on":{"unit":"quic.datagram","dir":"out","where":{"nth":3}},"do":[{"use":"junk","with":{"size":{"choice":[[20,1],[40,1]]}}}]},
	           {"on":{"unit":"quic.datagram","dir":"out","where":{"nth":5}},"do":[]}]}`,
	`{"shaping":1,"defs":{"j":{"params":{"s":"match_next"},"do":[{"inject":{"size":{"param":"s"},"size_fallback":1200,"content":{"random":{}}}}]}},
	  "rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"use":"j"}]}]}`,
	`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"size":4,"content":{"hex":"0xdeadbeef"}}},
	  {"inject":{"content":{"template":[{"name":"a","bytes":4,"kind":"random"}]}}}]}]}`,
	`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello"}},"do":[{"insert":{"frame":"ack","largest":{"uniform":[65536,16777215]},"ranges":{"uniform":[0,2]},"at":"start"}},{"insert":{"frame":"crypto","offset":{"uniform":[8192,12288]},"size":{"uniform":[1,8]},"fill":"zero","at":"before_crypto"}},{"insert":{"frame":"crypto","offset":9000,"client_hello":{"sni":"allowed.example"},"at":"after_crypto"}},{"tamper":{"field":"header.reserved_bits","op":"xor","value":{"uniform":[1,3]}}},{"split":{"field":"crypto","pieces":2}}]}]}`,
	// A low initial decoy makes this level 5, past the level-2 rules the
	// vocab checks.
	`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"low"},"initial":{"decoy":[{"offset":0,"size":8}]},
	  "rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":2}},"do":[{"drop":{}}]}]}`,
	// A prelude template of level 6, beside level-2 rules: the vocab
	// covers rules, so its level comes from them.
	`{"shaping":1,"prelude":[{"when":"flow_start","content":{"template":[{"name":"c","kind":"choice","options":["0x01","0x0203"]}]}}],
	  "rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":2}},"do":[{"drop":{}}]}]}`,
	// A rule's inject template of level 6.
	`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":2}},"do":[{"inject":{"content":{"template":[
	  {"name":"f","bytes":1,"kind":"const","value":192,"mask":240},{"name":"l","bytes":2,"kind":"length","of":"rest","varint":true},
	  {"name":"r","bytes":20,"kind":"random"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]},{"name":"h","kind":"hex","hex":"0x00"}]}}}]}]}`,
	// A dns.query rule, level 8.
	`{"shaping":1,"rules":[{"on":{"unit":"dns.query","dir":"out","p":50},"do":[{"encode":{"field":"question.name","chain":{"uniform":[1,16]},"via":"answer"}},
	  {"choose":[{"weight":1,"do":[{"insert":{"record":"question","copy":"pointer","type":255,"count":2}}]},{"weight":2,"do":[{"insert":{"record":"opt","udp_size":4096,"do":true,"options":[{"code":10,"size":8}]}},{"tamper":{"field":"header.flags","op":"or","value":512}},{"pad":{"trail":4}}]}]}]}]}`,
	// A tls.client_hello rule, level 9, with a parameterised def.
	`{"shaping":1,"defs":{"cut":{"params":{"n":{"uniform":[2,6]}},"do":[{"segment":{"pieces":{"param":"n"},"at":["tls.sni.middle"],"delay_ms":{"uniform":[0,20]}}}]}},
	  "rules":[{"on":{"unit":"tls.client_hello","dir":"out","p":80},"do":[{"split":{"field":"records","pieces":{"uniform":[3,8]},"at":["tls.extensions.start","tls.sni.start"]}},
	  {"choose":[{"weight":1,"do":[{"use":"cut","with":{"n":4}}]},{"weight":1,"do":[]}]}]}]}`,
	// A level-7 framing header beside a level-2 rule.
	`{"shaping":1,"framing":{"stages":[{"header":[{"name":"r","bytes":9,"kind":"random"}]}]},
	  "rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"duplicate":{}}]}]}`,
	`{"shaping":1,"name":"with-framing","framing":{"stages":[{"header":[{"name":"salt","bytes":8,"kind":"random"}]}]},
	  "rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"duplicate":{}}]}]}`,
}

// checkSound checks a spec that compiles, as glamour writes it: marshalled,
// with its defs, and as its canonical JSON, expanded.
func checkSound(t *testing.T, b []byte) {
	s, err := glamour.Parse(b)
	if err != nil || len(s.Rules) == 0 {
		return
	}
	p, err := glamour.Compile(s, glamour.CompileOptions{})
	if err != nil {
		return
	}
	schemas, err := vocabSchemas()
	if err != nil {
		t.Fatal(err)
	}
	// The level the rules and defs need: the vocab leaves initial, prelude
	// and framing unchecked, so a level only they need (a low decoy, a
	// tail in a prelude template or a framing header) doesn't count.
	rulesLevel := p.Level()
	if s.Initial != nil || s.Prelude != nil || s.Framing != nil {
		bare := *s
		bare.Initial, bare.Prelude, bare.Framing = nil, nil, nil
		rulesLevel = 0
		if q, err := glamour.Compile(&bare, glamour.CompileOptions{}); err == nil {
			rulesLevel = q.Level()
		}
	}
	written, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range [][]byte{written, p.CanonicalJSON()} {
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		for level := p.Level(); level <= glamour.LevelMax; level++ {
			if err := schemas[level].Validate(inst); err != nil {
				t.Fatalf("compiles at level %d but fails the level-%d vocab:\n%s\n%v", p.Level(), level, form, err)
			}
		}
		// And a level below the one its rules and defs need can't take it:
		// the vocab gates as the compiler does. It leaves initial unchecked,
		// so a level that comes only from initial (a low decoy) doesn't count.
		if l := rulesLevel - 1; l >= 2 {
			if schemas[l].Validate(inst) == nil {
				t.Fatalf("level %d rules pass the level-%d vocab:\n%s", rulesLevel, l, form)
			}
		}
	}
}

func TestVocabSchemas(t *testing.T) {
	if _, err := vocabSchemas(); err != nil {
		t.Fatal(err)
	}
	for i, s := range vocabSeeds {
		if _, err := glamour.CompileJSON([]byte(s), glamour.CompileOptions{}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		checkSound(t, []byte(s))
	}
	// The schema rejects what it can see is wrong.
	schemas, _ := vocabSchemas()
	for _, bad := range []string{
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{},"duplicate":{}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"count":17,"content":{"random":{}}}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"split":{"field":"crypto","pieces":8}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"insert":{"frame":"ping"}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"size":{"param":"n"},"content":{"random":{}}}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"content":{"random":{}}}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"size":20,"content":{"stun_binding_request":{}}}}]}]}`,
		`{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"inject":{"size":30,"size_fallback":1200,"content":{"random":{}}}}]}]}`,
	} {
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(bad)))
		if schemas[glamour.LevelMax].Validate(inst) == nil {
			t.Errorf("vocab accepts %s", bad)
		}
	}
}

// FuzzVocabSound: every spec with rules that Compile accepts is valid under
// the vocab at its level and every level above, and invalid below it.
func FuzzVocabSound(f *testing.F) {
	for _, s := range vocabSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(checkSound)
}
