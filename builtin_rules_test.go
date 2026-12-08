package glamour

import (
	"bytes"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// builtinRules writes each built-in spec's prelude and initial as rules
// (§17.2). Framing stays framing.
var builtinRules = map[string]string{
	"pre-initial-junk": `[{"on":{` + dgOut + `,"where":{"flow_start":true}},"do":[
		{"inject":{"count":1,"size":{"uniform":[8,64]},"content":{"random":{}},"set":[{"byte":0,"or":128}]}}]}]`,
	"quicprelude-default": `[{"on":{` + dgOut + `,"where":{"client_hello":true}},"do":[
		{"inject":{"count":1,"size":"match_next","size_fallback":1280,
		  "content":{"quic_invalid_initial":{"version":"reserved_random","dcid_len":8,"scid_len":8}}}}]}]`,
	"h3-tagged": `[{"on":{` + dgOut + `,"where":{"flow_start":true}},"do":[
		{"inject":{"count":1,"size":{"uniform":[24,48]},"content":{"template":[
		  {"name":"pform","bits":2,"kind":"const","value":3},
		  {"name":"prand","bits":6,"kind":"random"},
		  {"name":"pjunk","bytes":3,"kind":"random"},
		  {"name":"pts","bytes":4,"kind":"timestamp","unit":"s","epoch":"unix"},
		  {"name":"ptag","bytes":8,"kind":"tag"}]}}}]}]`,
	"webrtc-dtls": `[
		{"on":{` + dgOut + `,"where":{"flow_start":true}},"do":[
		  {"inject":{"count":{"uniform":[1,2]},"gap_ms":{"uniform":[5,30]},"content":{"stun_binding_request":{}}}}]},
		{"on":{"periodic_ms":{"uniform":[15000,25000]},"while_active_ms":60000},"do":[
		  {"inject":{"count":1,"content":{"stun_binding_request":{}}}}]}]`,
	"initial-split": `[{"on":{` + iniOut + `},"do":[
		{"split":{"field":"crypto","pieces":{"uniform":[2,4]},"at":["tls.sni.middle"]}},
		{"reorder":{"field":"crypto","order":"shuffle"}},
		{"insert":{"frame":"ping","count":{"uniform":[0,2]},"at":"random"}}]}]`,
	"initial-decoy": `[{"on":{` + iniOut + `},"do":[
		{"insert":{"frame":"ack","largest":{"uniform":[65536,16777215]},"ranges":{"uniform":[0,2]},"at":"start"}},
		{"insert":{"frame":"crypto","offset":{"uniform":[8192,12288]},"size":{"uniform":[1,8]},"fill":"zero","at":"before_crypto"}}]}]`,
}

// asRules is the built-in spec with its prelude and initial replaced by
// its rules.
func asRules(t *testing.T, name string) (*Program, error) {
	t.Helper()
	js, err := BuiltinJSON(name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(js)
	if err != nil {
		t.Fatal(err)
	}
	s.Prelude, s.Initial, s.Expect = nil, nil, nil
	// Strictly, as Parse reads a spec: a rule form with a field Parse
	// wouldn't take proves nothing.
	if err := strictUnmarshal([]byte(builtinRules[name]), &s.Rules); err != nil {
		return nil, err
	}
	return Compile(s, CompileOptions{})
}

// wireOf runs a client and server through a flow's opening, a few writes
// and its timers, and returns every datagram the client sent.
func wireOf(t *testing.T, p *Program, sd byte) [][]byte {
	pr := newPair(t, p)
	var err error
	if pr.c, err = p.newFlow(Env{Key: testKey, Seed: seed(sd), Role: RoleClient}, pr.c.clk, true); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, pkt := range [][]byte{quicInitial(1200), shortHeader(100, 1), shortHeader(300, 2)} {
		_, dgs := pr.send(t, pkt)
		for _, d := range dgs {
			out = append(out, append([]byte(nil), d.B...))
		}
	}
	for i := 0; i < 3; i++ {
		next := pr.c.NextTimer()
		if next == 0 {
			break
		}
		if len(out) > 0 && pr.clk.t > 1e9 {
			if gap := next - pr.clk.t; gap < 15e9 || gap > 25e9 {
				out = append(out, []byte(fmt.Sprintf("timer gap %d", gap)))
			}
		}
		pr.clk.t = next
		var b Batch
		pr.c.Tick(&b, pr.clk.now())
		for _, d := range b.d {
			out = append(out, append([]byte(nil), d.B...))
		}
	}
	return out
}

// Every built-in spec's prelude and initial can be written as rules, which
// behave as the sections they replace.
func TestBuiltinsAsRules(t *testing.T) {
	for _, name := range BuiltinNames() {
		b, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := builtinRules[name]
		if has := len(b.preludes) > 0 || b.init != nil; has != ok {
			t.Errorf("%s: a builtin with a prelude or initial needs a rule form here, and only one", name)
			continue
		}
		if !ok {
			continue
		}
		r, err := asRules(t, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if b.Class() != r.Class() {
			t.Errorf("%s: class %s as rules, %s as written", name, r.Class(), b.Class())
		}
		switch name {
		case "initial-split":
			compareSplits(t, name, b, r)
			continue
		case "webrtc-dtls":
			compareSTUN(t, name, b, r)
			continue
		case "initial-decoy":
			compareDecoys(t, name, b, r)
			continue
		}
		// Where the draws line up, the rules send the same bytes.
		for sd := byte(0); sd < 16; sd++ {
			bw, rw := wireOf(t, b, sd), wireOf(t, r, sd)
			if len(bw) != len(rw) {
				t.Fatalf("%s: seed %d: %d datagrams as rules, %d as written", name, sd, len(rw), len(bw))
			}
			for i := range bw {
				if !bytes.Equal(bw[i], rw[i]) {
					t.Fatalf("%s: seed %d: datagram %d differs", name, sd, i)
				}
			}
		}
	}
}

// compareSplits checks that the rules cut the Initial into the same
// shapes, CRYPTO frames and PINGs, over many flows, and that each keeps the
// ClientHello whole.
func compareSplits(t *testing.T, name string, b, r *Program) {
	ch := testClientHello(300)
	shapes := func(p *Program) []string {
		seen := map[string]bool{}
		for sd := byte(0); sd < 128; sd++ {
			pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
			got := encodeOne(t, clientFlow(t, string(p.CanonicalJSON()), sd), pkt)
			frames, _ := layout(t, openPlain(t, quicVersion1, got))
			var c, pings int
			var data []byte
			for _, f := range frames {
				switch f.kind {
				case 0x06:
					c++
					if end := f.off + len(f.data); end > len(data) {
						data = append(data, make([]byte, end-len(data))...)
					}
					copy(data[f.off:], f.data)
				case 0x01:
					pings++
				}
			}
			if !bytes.Equal(data, ch) {
				t.Fatalf("%s: seed %d lost the ClientHello", name, sd)
			}
			for _, f := range frames {
				if f.kind == 0x06 && bytes.Contains(f.data, []byte(testSNI)) {
					t.Fatalf("%s: seed %d: a CRYPTO frame carries the whole SNI", name, sd)
				}
			}
			seen[fmt.Sprintf("%d crypto, %d ping", c, pings)] = true
		}
		var out []string
		for k := range seen {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if bs, rs := shapes(b), shapes(r); !reflect.DeepEqual(bs, rs) {
		t.Errorf("%s: shapes %v as rules, %v as written", name, rs, bs)
	}
}

// compareSTUN checks that the rules open a flow with the same numbers of
// STUN binding requests and keep sending one per timer tick within 15–25 s.
func compareSTUN(t *testing.T, name string, b, r *Program) {
	shape := func(p *Program) []string {
		seen := map[string]bool{}
		for sd := byte(0); sd < 32; sd++ {
			w := wireOf(t, p, sd)
			lead, ticks := 0, 0
			for i, d := range w {
				stun := len(d) == 20 && d[0] == 0 && d[1] == 1
				switch {
				case bytes.HasPrefix(d, []byte("timer gap")):
					t.Fatalf("%s: seed %d: %s", name, sd, d)
				case stun && i == lead:
					lead++
				case stun:
					ticks++
				}
			}
			seen[fmt.Sprintf("%d opening, %d ticks", lead, ticks)] = true
		}
		var out []string
		for k := range seen {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if bs, rs := shape(b), shape(r); !reflect.DeepEqual(bs, rs) {
		t.Errorf("%s: %v as rules, %v as written", name, rs, bs)
	}
}

// compareDecoys checks that the rules put the same frames in the same
// order, a fake ACK, then the decoy, then the ClientHello, with the same
// ranges, and that the server's normalizer restores both to the Initial
// QUIC wrote.
func compareDecoys(t *testing.T, name string, b, r *Program) {
	ch := testClientHello(300)
	shapes := func(p *Program) []string {
		seen := map[string]bool{}
		for sd := byte(0); sd < 64; sd++ {
			got := encodeOne(t, clientFlow(t, string(p.CanonicalJSON()), sd), buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252))
			var kinds []string
			for _, f := range openInitial(t, quicVersion1, got) {
				switch {
				case f.kind == 0x02:
					largest, _, _ := readVarint(f.data, 1)
					if largest < 65536 || largest > 16777215 {
						t.Fatalf("%s: seed %d: ACK largest %d", name, sd, largest)
					}
					kinds = append(kinds, "ack")
				case f.kind == 0x06 && f.off >= decoyOffsetMin:
					if f.off > 12288 || len(f.data) < 1 || len(f.data) > 8 || !bytes.Equal(f.data, make([]byte, len(f.data))) {
						t.Fatalf("%s: seed %d: decoy at %d, %d bytes", name, sd, f.off, len(f.data))
					}
					kinds = append(kinds, "decoy")
				case f.kind == 0x06:
					kinds = append(kinds, "crypto")
				}
			}
			var s initialState
			if !s.normalize(got) || !bytes.Equal(stream(t, openInitial(t, quicVersion1, got)), ch) {
				t.Fatalf("%s: seed %d: the normalizer didn't restore the Initial", name, sd)
			}
			seen[strings.Join(kinds, " ")] = true
		}
		var out []string
		for k := range seen {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if bs, rs := shapes(b), shapes(r); !reflect.DeepEqual(bs, rs) {
		t.Errorf("%s: %v as rules, %v as written", name, rs, bs)
	}
}
