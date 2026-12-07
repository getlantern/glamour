package glamour

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func compileRules(t testing.TB, rules string) *Program {
	t.Helper()
	p, err := CompileJSON([]byte(`{"shaping":1,"rules":`+rules+`}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const dgOut = `"unit":"quic.datagram","dir":"out"`

func TestRulesCompileRejects(t *testing.T) {
	inj := `{"inject":{"size":100,"content":{"random":{}}}}`
	nest := func(depth int) string {
		s := `{"duplicate":{}}`
		for i := 1; i < depth; i++ {
			s = `{"duplicate":{},"branches":[[` + s + `]]}`
		}
		return s
	}
	many := make([]string, capRules+1)
	for i := range many {
		many[i] = `{"on":{` + dgOut + `},"do":[]}`
	}
	cases := map[string]string{
		"unknown unit":             `[{"on":{"unit":"quic.stream","dir":"out"},"do":[]}]`,
		"dir in":                   `[{"on":{"unit":"quic.datagram","dir":"in"},"do":[]}]`,
		"no dir":                   `[{"on":{"unit":"quic.datagram"},"do":[]}]`,
		"no trigger":               `[{"on":{},"do":[]}]`,
		"unit and timer":           `[{"on":{` + dgOut + `,"periodic_ms":2000,"while_active_ms":5000},"do":[]}]`,
		"missing do":               `[{"on":{` + dgOut + `}}]`,
		"two actions":              `[{"on":{` + dgOut + `},"do":[{"drop":{},"duplicate":{}}]}]`,
		"no action":                `[{"on":{` + dgOut + `},"do":[{}]}]`,
		"drop not last":            `[{"on":{` + dgOut + `},"do":[{"drop":{}},` + inj + `]}]`,
		"delay real unit":          `[{"on":{` + dgOut + `},"do":[{"delay":{"ms":10}}]}]`,
		"delay shared list":        `[{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[{"delay":{"ms":10}}]]}]}]`,
		"delay over cap":           `[{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":201}}]]}]}]`,
		"three branches":           `[{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[],[],[]]}]}]`,
		"branches on inject":       `[{"on":{` + dgOut + `},"do":[{"inject":{"size":100,"content":{"random":{}}},"branches":[[]]}]}]`,
		"too deep":                 `[{"on":{` + dgOut + `},"do":[` + nest(capRuleDepth+1) + `]}]`,
		"too many outputs":         `[{"on":{` + dgOut + `},"do":[` + nest(4) + `]}]`,
		"too many injected":        `[{"on":{` + dgOut + `},"do":[{"inject":{"count":9,"size":100,"content":{"random":{}}}},{"inject":{"count":8,"size":100,"content":{"random":{}}}}]}]`,
		"too much blocking":        `[{"on":{` + dgOut + `},"do":[{"inject":{"count":3,"gap_ms":70,"size":100,"content":{"random":{}}}}]}]`,
		"match_next after":         `[{"on":{` + dgOut + `},"do":[{"inject":{"at":"after","size":"match_next","content":{"random":{}}}}]}]`,
		"bad at":                   `[{"on":{` + dgOut + `},"do":[{"inject":{"at":"middle","size":100,"content":{"random":{}}}}]}]`,
		"p over 100":               `[{"on":{` + dgOut + `,"p":101},"do":[]}]`,
		"one choice":               `[{"on":{` + dgOut + `},"do":[{"choose":[{"weight":1,"do":[]}]}]}]`,
		"zero weight":              `[{"on":{` + dgOut + `},"do":[{"choose":[{"weight":0,"do":[]},{"weight":1,"do":[]}]}]}]`,
		"nth zero":                 `[{"on":{` + dgOut + `,"where":{"nth":0}},"do":[]}]`,
		"nth reversed":             `[{"on":{` + dgOut + `,"where":{"nth":[5,2]}},"do":[]}]`,
		"timer duplicate":          `[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"duplicate":{}}]}]`,
		"timer drop":               `[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"drop":{}}]}]`,
		"timer where":              `[{"on":{"periodic_ms":2000,"while_active_ms":5000,"where":{"nth":1}},"do":[]}]`,
		"timer too fast":           `[{"on":{"periodic_ms":10,"while_active_ms":5000},"do":[]}]`,
		"timer forever":            `[{"on":{"periodic_ms":2000},"do":[]}]`,
		"timer match_next":         `[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"inject":{"size":"match_next","content":{"random":{}}}}]}]`,
		"too many rules":           `[` + strings.Join(many, ",") + `]`,
		"bad content":              `[{"on":{` + dgOut + `},"do":[{"inject":{"content":{"random":{}}}}]}]`,
		"unknown key":              `[{"on":{` + dgOut + `},"do":[{"tamper":{}}]}]`,
		"delay only copy":          `[{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[{"drop":{}}],[{"delay":{"ms":20}}]]}]}]`,
		"delay after choose":       `[{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"drop":{}}]}]}],[{"delay":{"ms":20}}]]}]}]`,
		"match_next dropped":       `[{"on":{` + dgOut + `},"do":[{"inject":{"size":"match_next","content":{"random":{}}}},{"drop":{}}]}]`,
		"too many steps":           `[{"on":{` + dgOut + `},"do":[` + strings.TrimSuffix(strings.Repeat(`{"inject":{"count":0,"size":10,"content":{"random":{}}}},`, capRuleSteps+1), ",") + `]}]`,
		"match_next, choose drops": `[{"on":{` + dgOut + `},"do":[{"inject":{"size":"match_next","content":{"random":{}}}},{"choose":[{"weight":1,"do":[{"drop":{}}]},{"weight":1,"do":[]}]}]}]`,
		"match_next, copies drop":  `[{"on":{` + dgOut + `},"do":[{"inject":{"size":"match_next","content":{"random":{}}}},{"duplicate":{},"branches":[[{"drop":{}}]]}]}]`,
		"nth three":                `[{"on":{` + dgOut + `,"where":{"nth":[1,2,3]}},"do":[]}]`,
		"nth one":                  `[{"on":{` + dgOut + `,"where":{"nth":[1]}},"do":[]}]`,
		"delay in choose":          `[{"on":{` + dgOut + `},"do":[{"choose":[{"weight":1,"do":[{"delay":{"ms":20}}]},{"weight":1,"do":[]}]}]}]`,
		"timers together":          `[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"inject":{"count":2,"gap_ms":60,"size":10,"content":{"random":{}}}}]},{"on":{"periodic_ms":3000,"while_active_ms":5000},"do":[{"inject":{"count":2,"gap_ms":50,"size":10,"content":{"random":{}}}}]}]`,
	}
	for name, rules := range cases {
		if _, err := CompileJSON([]byte(`{"shaping":1,"rules":`+rules+`}`), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	// Prelude gaps and a rule's share one write's 200 ms.
	js := `{"shaping":1,"prelude":[{"when":"flow_start","count":2,"gap_ms":60,"size":100,"content":{"random":{}}}],
		"rules":[{"on":{` + dgOut + `},"do":[{"inject":{"count":2,"gap_ms":50,"size":100,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Error("prelude and rule blocking over 200 ms compiled")
	}
	// A tick fires periodic preludes and timer rules together.
	js = `{"shaping":1,"prelude":[{"when":{"periodic_ms":2000,"while_active_ms":5000},"count":2,"gap_ms":60,"size":10,"content":{"random":{}}}],
		"rules":[{"on":{"periodic_ms":3000,"while_active_ms":5000},"do":[{"inject":{"count":2,"gap_ms":50,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Error("a periodic prelude and a timer rule over 200 ms together compiled")
	}
	// A write can wait out a periodic prelude's tick, then its own gaps.
	js = `{"shaping":1,"prelude":[{"when":{"periodic_ms":2000,"while_active_ms":5000},"count":2,"gap_ms":75,"size":10,"content":{"random":{}}}],
		"rules":[{"on":{` + dgOut + `},"do":[{"inject":{"count":2,"gap_ms":50,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Error("a periodic prelude's tick and a write over 200 ms together compiled")
	}
	// Within the budget, both kinds compile.
	js = `{"shaping":1,"prelude":[{"when":{"periodic_ms":2000,"while_active_ms":5000},"count":2,"gap_ms":50,"size":10,"content":{"random":{}}}],
		"rules":[{"on":{"periodic_ms":3000,"while_active_ms":5000},"do":[{"inject":{"count":1,"gap_ms":40,"size":10,"content":{"random":{}}}}]},
		{"on":{` + dgOut + `},"do":[{"inject":{"count":1,"gap_ms":60,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err != nil {
		t.Errorf("200 ms in all compiled with an error: %v", err)
	}
	// At most one unit rule fires per write, so two costly ones compile.
	js = `{"shaping":1,"rules":[{"on":{` + dgOut + `,"where":{"nth":1}},"do":[{"inject":{"count":3,"gap_ms":50,"size":10,"content":{"random":{}}}}]},
		{"on":{` + dgOut + `,"where":{"nth":2}},"do":[{"inject":{"count":3,"gap_ms":50,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err != nil {
		t.Errorf("two 150 ms unit rules: %v", err)
	}
	// Counts are bounded by their highest value.
	js = `{"shaping":1,"rules":[{"on":{` + dgOut + `},"do":[{"inject":{"count":{"uniform":[1,3]},"gap_ms":70,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Error("a count over the cap only at its highest compiled")
	}
	// A write can wait for a tick, then block for its own gaps.
	js = `{"shaping":1,"rules":[{"on":{"periodic_ms":3000,"while_active_ms":5000},"do":[{"inject":{"count":2,"gap_ms":60,"size":10,"content":{"random":{}}}}]},
		{"on":{` + dgOut + `},"do":[{"inject":{"count":2,"gap_ms":50,"size":10,"content":{"random":{}}}}]}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
		t.Error("a tick and a write over 200 ms together compiled")
	}
}

func TestRulesLevelAndHash(t *testing.T) {
	plain := `{"shaping":1,"prelude":[{"when":"flow_start","size":100,"content":{"random":{}}}]}`
	p, err := CompileJSON([]byte(plain), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Level() != 1 || bytes.Contains(p.CanonicalJSON(), []byte("rules")) {
		t.Fatalf("a spec without rules is level %d, canonical %s", p.Level(), p.CanonicalJSON())
	}
	r := compileRules(t, `[{"on":{`+dgOut+`,"where":{"nth":1}},"do":[{"duplicate":{}}]}]`)
	if r.Level() != levelRules || r.Class() != ClientOnly {
		t.Fatalf("rules spec is level %d, class %s", r.Level(), r.Class())
	}
	// nth 1 and nth [1, 1] are one spelling.
	r2 := compileRules(t, `[{"on":{`+dgOut+`,"where":{"nth":[1,1]}},"do":[{"duplicate":{}}]}]`)
	if r.Hash() != r2.Hash() {
		t.Fatal("nth 1 and [1, 1] hash differently")
	}
	if !strings.Contains(r.Explain(), "rule[0]:") {
		t.Fatalf("Explain leaves out the rule:\n%s", r.Explain())
	}
}

func TestRuleInject(t *testing.T) {
	p := compileRules(t, `[
		{"on":{`+dgOut+`,"where":{"flow_start":true}},"do":[{"inject":{"count":2,"size":"match_next","content":{"random":{}}}}]},
		{"on":{`+dgOut+`,"where":{"nth":2}},"do":[{"inject":{"at":"after","size":30,"content":{"random":{}}}}]}]`)
	pr := newPair(t, p)
	pkt := quicInitial(1200)
	got, dgs := pr.send(t, pkt)
	if len(dgs) != 3 || len(dgs[0].B) != 1200 || len(dgs[1].B) != 1200 || !bytes.Equal(dgs[2].B, pkt) {
		t.Fatalf("flow start sent %d datagrams", len(dgs))
	}
	if len(got) != 3 { // a passthrough server delivers everything
		t.Fatalf("delivered %d", len(got))
	}
	pkt2 := shortHeader(100, 2)
	_, dgs = pr.send(t, pkt2)
	if len(dgs) != 2 || !bytes.Equal(dgs[0].B, pkt2) || len(dgs[1].B) != 30 {
		t.Fatalf("second write sent %d datagrams", len(dgs))
	}
	_, dgs = pr.send(t, pkt2)
	if len(dgs) != 1 {
		t.Fatalf("third write sent %d datagrams", len(dgs))
	}
}

func TestRuleDuplicateDelayDrop(t *testing.T) {
	p := compileRules(t, `[
		{"on":{`+dgOut+`,"where":{"nth":1}},"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":50}}]]}]},
		{"on":{`+dgOut+`,"where":{"nth":2}},"do":[{"drop":{}}]}]`)
	pr := newPair(t, p)
	pkt := shortHeader(200, 7)
	_, dgs := pr.send(t, pkt)
	if len(dgs) != 2 || !bytes.Equal(dgs[0].B, pkt) || !bytes.Equal(dgs[1].B, pkt) {
		t.Fatalf("duplicate sent %d datagrams", len(dgs))
	}
	if dgs[0].Delay != 0 || dgs[1].Delay != 50*time.Millisecond {
		t.Fatalf("delays %v, %v; want 0, 50ms on the copy only", dgs[0].Delay, dgs[1].Delay)
	}
	if _, dgs = pr.send(t, pkt); len(dgs) != 0 {
		t.Fatalf("drop sent %d datagrams", len(dgs))
	}
	if _, dgs = pr.send(t, pkt); len(dgs) != 1 {
		t.Fatalf("third write sent %d datagrams", len(dgs))
	}
}

func TestRuleFramedDuplicate(t *testing.T) {
	s := mustParse(t, "h3-tagged")
	s.Rules = []RuleSpec{}
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`},"do":[
		{"inject":{"size":100,"content":{"random":{}}}},
		{"duplicate":{}}]}]`), &s.Rules); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	pkt := shortHeader(300, 4)
	got, dgs := pr.send(t, pkt)
	// The injected datagram bypasses framing, so the server drops it, and
	// each copy is framed on its own.
	if len(got) != 2 || !bytes.Equal(got[0], pkt) || !bytes.Equal(got[1], pkt) {
		t.Fatalf("sent %d, delivered %d", len(dgs), len(got))
	}
	if n := len(dgs); n < 3 || bytes.Equal(dgs[n-2].B, dgs[n-1].B) {
		t.Fatal("the two copies were framed identically")
	}
}

func TestRuleFallThrough(t *testing.T) {
	p := compileRules(t, `[
		{"on":{`+dgOut+`,"p":0},"do":[{"drop":{}}]},
		{"on":{`+dgOut+`},"do":[{"duplicate":{}}]},
		{"on":{`+dgOut+`},"do":[{"drop":{}}]}]`)
	if len(p.Notes()) == 0 || !strings.Contains(p.Notes()[len(p.Notes())-1], "rules[2] never fires") {
		t.Fatalf("no shadowing note: %q", p.Notes())
	}
	pr := newPair(t, p)
	if _, dgs := pr.send(t, shortHeader(50, 1)); len(dgs) != 2 {
		t.Fatalf("sent %d datagrams; want the second rule's duplicate", len(dgs))
	}
}

func TestRuleChoose(t *testing.T) {
	p := compileRules(t, `[{"on":{`+dgOut+`},"do":[{"choose":[
		{"weight":1,"do":[{"drop":{}}]},
		{"weight":3,"do":[{"duplicate":{}}]}]}]}]`)
	counts := map[int]int{}
	for i := 0; i < 400; i++ {
		pr := newPair(t, p)
		pr.c.rng = newPRNG(seedFrom(seed(byte(i))))
		_, dgs := pr.send(t, shortHeader(50, 1))
		counts[len(dgs)]++
	}
	if counts[0] < 60 || counts[2] < 240 || counts[0]+counts[2] != 400 {
		t.Fatalf("choose outcomes %v; want about 1:3 drops to duplicates", counts)
	}
}

func TestRuleBudgetIsWhole(t *testing.T) {
	// Each write would inject 10 datagrams and a copy. Once fewer than 11
	// fit in the flow's budget of 64, the tree is skipped whole.
	p := compileRules(t, `[{"on":{`+dgOut+`},"do":[{"inject":{"count":10,"size":50,"content":{"random":{}}}},{"duplicate":{}}]}]`)
	pr := newPair(t, p)
	created := 0
	for i := 0; i < 10; i++ {
		_, dgs := pr.send(t, shortHeader(50, 1))
		switch len(dgs) {
		case 12:
			created += 11
		case 1:
		default:
			t.Fatalf("write %d sent %d datagrams: a partial tree", i, len(dgs))
		}
	}
	if created != 55 {
		t.Fatalf("created %d units; want 5 whole trees", created)
	}
}

func TestRuleUndo(t *testing.T) {
	s := mustParse(t, "salamander-compat")
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`,"where":{"nth":1}},"do":[{"duplicate":{}}]}]`), &s.Rules); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	var b Batch
	if err := pr.c.Encode(&b, make([]byte, capWire), pr.clk.now()); err == nil {
		t.Fatal("an oversized packet encoded")
	}
	// The failed write is undone, so the next one is still the first.
	if _, dgs := pr.send(t, shortHeader(100, 1)); len(dgs) != 2 {
		t.Fatalf("sent %d datagrams; the failed write counted toward nth", len(dgs))
	}

	// every_packets state is undone too: with a threshold of 2, a refused
	// write must not count.
	s.Rules = nil
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`,"where":{"every_packets":2}},"do":[{"duplicate":{}}]}]`), &s.Rules); err != nil {
		t.Fatal(err)
	}
	if p, err = Compile(s, CompileOptions{}); err != nil {
		t.Fatal(err)
	}
	pr = newPair(t, p)
	pr.send(t, shortHeader(100, 1)) // 1 of 2
	if err := pr.c.Encode(&b, make([]byte, capWire), pr.clk.now()); err == nil {
		t.Fatal("an oversized packet encoded")
	}
	if _, dgs := pr.send(t, shortHeader(100, 1)); len(dgs) != 2 {
		t.Fatalf("sent %d datagrams; want the second counted write duplicated", len(dgs))
	}
}

func TestRuleTimer(t *testing.T) {
	p := compileRules(t, `[{"on":{"periodic_ms":2000,"while_active_ms":5000},"do":[{"inject":{"size":40,"content":{"random":{}}}}]}]`)
	pr := newPair(t, p)
	if _, dgs := pr.send(t, shortHeader(100, 1)); len(dgs) != 1 {
		t.Fatalf("write sent %d datagrams", len(dgs))
	}
	next := pr.c.NextTimer()
	if next == 0 {
		t.Fatal("no timer while active")
	}
	pr.clk.t = next
	var b Batch
	pr.c.Tick(&b, pr.clk.now())
	if b.Len() != 1 || len(b.d[0].B) != 40 {
		t.Fatalf("tick sent %d datagrams", b.Len())
	}
	pr.clk.advance(60e9)
	b.Reset()
	pr.c.Tick(&b, pr.clk.now())
	if b.Len() != 0 || pr.c.NextTimer() != 0 {
		t.Fatal("an idle flow kept injecting")
	}
}

func TestRuleNoAllocs(t *testing.T) {
	p := compileRules(t, `[{"on":{`+dgOut+`},"do":[{"inject":{"count":2,"size":50,"content":{"random":{}}}},
		{"choose":[{"weight":1,"do":[]},{"weight":1,"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":5}}]]}]}]}]}]`)
	pr := newPair(t, p)
	pkt := shortHeader(1200, 9)
	var b Batch
	for i := 0; i < 3; i++ {
		b.Reset()
		pr.c.Encode(&b, pkt, pr.clk.now())
	}
	short := false
	if n := testing.AllocsPerRun(200, func() {
		pr.c.injected, pr.c.injBytes = 0, 0 // keep the tree within budget
		b.Reset()
		pr.c.Encode(&b, pkt, pr.clk.now())
		short = short || b.Len() < 3
	}); n != 0 {
		t.Fatalf("%v allocs per Encode", n)
	}
	if short {
		t.Fatal("a tree was skipped, so the test measured the fallback")
	}
}

// TestRuleAfterInitialRewrite: a rule's injected datagram must not land in
// the buffer holding the rewritten Initial.
func TestRuleAfterInitialRewrite(t *testing.T) {
	plain := mustParse(t, "initial-split")
	withRule := mustParse(t, "initial-split")
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`,"where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":{"random":{}}}}]}]`), &withRule.Rules); err != nil {
		t.Fatal(err)
	}
	var want []byte
	for _, s := range []*Spec{plain, withRule} {
		p, err := Compile(s, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pr := newPair(t, p)
		pkt := buildInitial(t, quicVersion1, cryptoFrame(0, testClientHello(300)), 1252)
		_, dgs := pr.send(t, pkt)
		last := dgs[len(dgs)-1].B
		if want == nil {
			if bytes.Equal(last, pkt) {
				t.Fatal("initial-split left the Initial as it was")
			}
			want = last
			continue
		}
		openInitial(t, quicVersion1, last)
		// The rule draws after the rewrite, so the Initial is the same.
		if len(dgs) != 2 || !bytes.Equal(last, want) {
			t.Fatalf("sent %d datagrams; the Initial changed under the rule", len(dgs))
		}
	}
}

// h3Rule returns h3-tagged with one rule that injects the given content at
// the second datagram.
func h3Rule(t *testing.T, content string) *Program {
	t.Helper()
	s := mustParse(t, "h3-tagged")
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`,"where":{"nth":2}},"do":[{"inject":{"size":40,"content":`+content+`}}]}]`), &s.Rules); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	h3Opener   = `{"template":[{"name":"a","bits":2,"kind":"const","value":3},{"name":"b","bits":6,"kind":"random"},{"name":"c","bytes":3,"kind":"random"},{"name":"d","bytes":4,"kind":"timestamp","unit":"s","epoch":"unix"},{"name":"e","bytes":8,"kind":"tag"}]}`
	h3Distinct = `{"template":[{"name":"a","bits":2,"kind":"const","value":2},{"name":"b","bits":6,"kind":"random"},{"name":"c","bytes":3,"kind":"random"},{"name":"d","bytes":4,"kind":"timestamp","unit":"s","epoch":"unix"},{"name":"e","bytes":8,"kind":"tag"}]}`
)

func TestRuleInjectsAndMasquerade(t *testing.T) {
	if !h3Rule(t, h3Distinct).Masquerade() {
		t.Fatal("a tagged, timestamped, distinct rule inject turned masquerade off")
	}
	if h3Rule(t, `{"random":{}}`).Masquerade() {
		t.Fatal("an untagged rule inject kept masquerade on")
	}
	if h3Rule(t, h3Opener).Masquerade() {
		t.Fatal("a rule inject that looks like the opener kept masquerade on")
	}
}

func TestServerRecognisesRuleInjects(t *testing.T) {
	p := h3Rule(t, h3Distinct)
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey, Role: RoleClient})
	if err != nil {
		t.Fatal(err)
	}
	pkts := [][]byte{shortHeader(100, 1), shortHeader(100, 2)}
	buf := make([]byte, 2048)
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, pkt := range pkts {
		if _, err := cli.Write(pkt); err != nil {
			t.Fatal(err)
		}
		n, _, err := srv.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("delivered %x (%v)", buf[:n], err)
		}
	}
	if s := srv.Stats(); s.TagFail.Load()+s.Malformed.Load() != 0 {
		t.Fatalf("the rule inject counted as %d tag failures, %d malformed", s.TagFail.Load(), s.Malformed.Load())
	}
}

// TestRuleCopyBytesBudget: a framed copy is charged what it puts on the
// wire, padding and fragments included, not the packet's own length.
func TestRuleCopyBytesBudget(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"framing":{"stages":[{"header":[
		{"name":"x","bytes":1,"kind":"random"},{"name":"pl","bytes":2,"kind":"length","of":"padding"}],
		"pad":{"wire_size":1200}}]},
		"rules":[{"on":{`+dgOut+`},"do":[{"duplicate":{}}]}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	pr.c.peer.maxInner = 1200 // a large packet set the padding ceiling
	copyBytes := 0
	for i := 0; i < 200; i++ {
		_, dgs := pr.send(t, shortHeader(20, byte(i)))
		if len(dgs) == 2 {
			copyBytes += len(dgs[1].B)
		}
	}
	if copyBytes == 0 || copyBytes > capPreludeBytesPerFlow {
		t.Fatalf("copies put %d bytes on the wire; the budget is %d", copyBytes, capPreludeBytesPerFlow)
	}
}

// TestRuleCopiesCounted: every copy counts as created, even when the
// original is dropped and a copy is the only one left of it.
func TestRuleCopiesCounted(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_prelude_per_flow":2},"rules":[{"on":{`+dgOut+`},"do":[
		{"inject":{"size":30,"content":{"random":{}}}},
		{"duplicate":{},"branches":[[{"drop":{}}],[{"duplicate":{}}]]}]}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	// One injected unit and two copies is three created units, over the
	// budget of 2, so the tree is skipped and the packet goes out alone.
	if _, dgs := pr.send(t, shortHeader(50, 1)); len(dgs) != 1 {
		t.Fatalf("sent %d datagrams; the tree fit a budget of 2", len(dgs))
	}
}

// TestRuleCopyChargesNoHandshake: when the original is dropped and a copy
// goes first, the handshake messages it opens with aren't charged to it.
func TestRuleCopyChargesNoHandshake(t *testing.T) {
	s := mustParse(t, "utp-bt")
	if err := json.Unmarshal([]byte(`[{"on":{`+dgOut+`},"do":[{"duplicate":{},"branches":[[{"drop":{}}],[]]}]}]`), &s.Rules); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.hsInit) == 0 {
		t.Fatal("utp-bt sends no handshake first; the test needs one")
	}
	pr := newPair(t, p)
	pkt := shortHeader(100, 1)
	_, dgs := pr.send(t, pkt)
	if len(dgs) != len(p.hsInit)+1 {
		t.Fatalf("sent %d datagrams", len(dgs))
	}
	if want := len(dgs[len(dgs)-1].B); pr.c.injBytes != want {
		t.Fatalf("charged %d bytes; the copy itself is %d", pr.c.injBytes, want)
	}
}
