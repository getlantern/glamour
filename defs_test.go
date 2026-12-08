package glamour

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func compileSpec(t testing.TB, js string) *Program {
	t.Helper()
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A spec that uses defs and the same spec written out by hand are one
// program: the same canonical JSON, hash, level and bytes on the wire.
func TestDefsExpandToSameProgram(t *testing.T) {
	withDefs := `{"shaping":1,
	  "defs":{
	    "sni_split":{"params":{"pieces":{"uniform":[2,4]},"pings":{"uniform":[0,2]}},
	      "do":[{"split":{"field":"crypto","pieces":{"param":"pieces"},"at":["tls.sni.middle"]}},
	            {"reorder":{"field":"crypto","order":"shuffle"}},
	            {"insert":{"frame":"ping","count":{"param":"pings"}}}]},
	    "junk":{"params":{"size":{"uniform":[8,64]}},
	      "do":[{"inject":{"size":{"param":"size"},"content":{"random":{}},"set":[{"byte":0,"or":128}]}}]}},
	  "rules":[
	    {"on":{` + iniOut + `},"do":[{"choose":[
	      {"weight":1,"do":[{"use":"sni_split","with":{"pieces":3}}]},
	      {"weight":1,"do":[{"pad":{"lead":{"uniform":[0,20]}}},{"use":"sni_split"}]}]}]},
	    {"on":{` + dgOut + `,"where":{"nth":2}},"do":[{"use":"junk","with":{"size":{"uniform":[20,40]}}}]}]}`
	byHand := `{"shaping":1,
	  "rules":[
	    {"on":{` + iniOut + `},"do":[{"choose":[
	      {"weight":1,"do":[{"split":{"field":"crypto","pieces":3,"at":["tls.sni.middle"]}},
	                        {"reorder":{"field":"crypto","order":"shuffle"}},
	                        {"insert":{"frame":"ping","count":{"uniform":[0,2]}}}]},
	      {"weight":1,"do":[{"pad":{"lead":{"uniform":[0,20]}}},
	                        {"split":{"field":"crypto","pieces":{"uniform":[2,4]},"at":["tls.sni.middle"]}},
	                        {"reorder":{"field":"crypto","order":"shuffle"}},
	                        {"insert":{"frame":"ping","count":{"uniform":[0,2]}}}]}]}]},
	    {"on":{` + dgOut + `,"where":{"nth":2}},"do":[{"inject":{"size":{"uniform":[20,40]},"content":{"random":{}},"set":[{"byte":0,"or":128}]}}]}]}`
	a, b := compileSpec(t, withDefs), compileSpec(t, byHand)
	if !bytes.Equal(a.CanonicalJSON(), b.CanonicalJSON()) || a.Hash() != b.Hash() || a.Level() != b.Level() {
		t.Fatalf("expansion differs:\n%s\n%s", a.CanonicalJSON(), b.CanonicalJSON())
	}
	for _, w := range []string{`"defs"`, `"use"`, `"param"`} {
		if bytes.Contains(a.CanonicalJSON(), []byte(w)) {
			t.Fatalf("canonical JSON still holds %s", w)
		}
	}
	// The canonical JSON is the spec a client is sent: it compiles alone.
	if c := compileSpec(t, string(a.CanonicalJSON())); c.Hash() != a.Hash() {
		t.Fatal("canonical JSON recompiles to another hash")
	}
	ch := testClientHello(300)
	for seed := byte(0); seed < 32; seed++ {
		pkt := buildInitial(t, quicVersion1, cryptoFrame(0, ch), 1252)
		x := encodeOne(t, clientFlow(t, withDefs, seed), pkt)
		y := encodeOne(t, clientFlow(t, byHand, seed), pkt)
		if !bytes.Equal(x, y) {
			t.Fatalf("seed %d: the Initials differ", seed)
		}
	}
	pa, pb := newPair(t, a), newPair(t, b)
	pa.send(t, quicInitial(1200))
	pb.send(t, quicInitial(1200))
	_, da := pa.send(t, shortHeader(100, 2))
	_, db := pb.send(t, shortHeader(100, 2))
	if len(da) != 2 || len(da) != len(db) || !bytes.Equal(da[0].B, db[0].B) {
		t.Fatal("the injected datagrams differ")
	}
	if n := len(da[0].B); n < 20 || n > 40 {
		t.Fatalf("with set size %d, not 20–40", n)
	}
}

// Compile leaves the caller's spec as written.
func TestDefsLeaveSpecAlone(t *testing.T) {
	s, err := Parse([]byte(`{"shaping":1,"defs":{"d":{"params":{"n":1},"do":[{"insert":{"frame":"ping","count":{"param":"n"}}}]}},
	  "rules":[{"on":{` + iniOut + `},"do":[{"use":"d","with":{"n":2}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(s, CompileOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(s.Defs) != 1 || s.Rules[0].Do[0].Use != "d" || s.Defs["d"].Do[0].Insert.Count.Param != "n" {
		t.Fatal("Compile changed the spec")
	}
}

// A def is checked where a rule uses it, so one no rule uses is refused
// rather than carried unchecked, however wrong its steps.
func TestDefsUnused(t *testing.T) {
	for _, do := range []string{`[{"drop":{}}]`, `[{"split":{"field":"bogus","pieces":0}}]`} {
		_, err := CompileJSON([]byte(`{"shaping":1,"defs":{"spare":{"do":`+do+`}},"rules":[{"on":{`+dgOut+`},"do":[]}]}`), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), "defs.spare: no rule uses it") {
			t.Fatalf("%s: got %v", do, err)
		}
	}
}

func TestDefsReject(t *testing.T) {
	ping := `{"do":[{"insert":{"frame":"ping"}}]}`
	rule := func(do string) string { return `"rules":[{"on":{` + iniOut + `},"do":` + do + `}]` }
	spec := func(defs, do string) string { return `{"shaping":1,"defs":{` + defs + `},` + rule(do) + `}` }
	var many []string
	for i := 0; i <= capDefs; i++ {
		many = append(many, fmt.Sprintf(`"d%d":%s`, i, ping))
	}
	var params, uses []string
	for i := 0; i <= capDefParams; i++ {
		params = append(params, fmt.Sprintf(`"p%d":1`, i))
		uses = append(uses, fmt.Sprintf(`{"insert":{"frame":"ping","count":{"param":"p%d"}}}`, i))
	}
	long := strings.Repeat(`{"reorder":{"field":"frames","order":"keep"}},`, capRuleSteps)
	long = `[` + long + `{"reorder":{"field":"frames","order":"keep"}}]`
	half := strings.Repeat(`{"reorder":{"field":"frames","order":"keep"}},`, capRuleSteps/2-1)
	half = `{"do":[` + half + `{"reorder":{"field":"frames","order":"keep"}}]}`
	cases := map[string]struct{ spec, want string }{
		"too many defs":          {spec(strings.Join(many, ","), `[]`), "over the cap of 16"},
		"bad name":               {spec(`"`+strings.Repeat("a", 33)+`":`+ping, `[]`), "a name is up to 32"},
		"bad param name":         {spec(`"d":{"params":{"`+strings.Repeat("n", 33)+`":1},"do":[{"insert":{"frame":"ping","count":{"param":"`+strings.Repeat("n", 33)+`"}}}]}`, `[{"use":"d"}]`), "a name is up to 32"},
		"too many params":        {spec(`"d":{"params":{`+strings.Join(params, ",")+`},"do":[`+strings.Join(uses, ",")+`]}`, `[{"use":"d"}]`), "over the cap of 8"},
		"default is a param":     {spec(`"d":{"params":{"n":{"param":"m"}},"do":[{"insert":{"frame":"ping","count":{"param":"n"}}}]}`, `[{"use":"d"}]`), "not a param"},
		"empty def":              {spec(`"d":{"do":[]}`, `[{"use":"d"}]`), "at least one step"},
		"def uses a def":         {spec(`"a":`+ping+`,"b":{"do":[{"use":"a"}]}`, `[{"use":"b"}]`), "defs.b.do[0]: a def can't use"},
		"def uses in choose":     {spec(`"a":`+ping+`,"b":{"do":[{"choose":[{"weight":1,"do":[{"use":"a"}]}]}]}`, `[{"use":"b"}]`), "can't use another def"},
		"long def":               {spec(`"d":{"do":`+long+`}`, `[{"use":"d"}]`), "33 steps, over the cap of 32"},
		"undeclared param":       {spec(`"d":{"do":[{"insert":{"frame":"ping","count":{"param":"n"}}}]}`, `[{"use":"d"}]`), `param "n" isn't declared`},
		"unused param":           {spec(`"d":{"params":{"n":1},"do":[{"insert":{"frame":"ping"}}]}`, `[{"use":"d"}]`), "params.n: declared but never used"},
		"no such def":            {spec(`"d":`+ping, `[{"use":"e"}]`), `use "e": no such def`},
		"no such param":          {spec(`"d":`+ping, `[{"use":"d","with":{"n":1}}]`), `with.n: def "d" has no such param`},
		"with a param":           {spec(`"d":{"params":{"n":1},"do":[{"insert":{"frame":"ping","count":{"param":"n"}}}]}`, `[{"use":"d","with":{"n":{"param":"n"}}}]`), "with.n: a value is a distribution"},
		"use plus an action":     {spec(`"d":`+ping, `[{"use":"d","drop":{}}]`), "a use step takes only with"},
		"with without use":       {spec(`"d":`+ping, `[{"insert":{"frame":"ping"},"with":{"n":1}}]`), "with needs use"},
		"expands past cap":       {spec(`"d":`+half, `[{"use":"d"},{"use":"d"},{"use":"d"}]`), `rules[0].do[2]: use "d" expands past the cap of 32`},
		"param in a rule":        {`{"shaping":1,` + rule(`[{"insert":{"frame":"ping","count":{"param":"n"}}}]`) + `}`, `rules[0].do[0].insert.count: param "n" is outside a def`},
		"param in a prelude":     {`{"shaping":1,"prelude":[{"when":"flow_start","size":{"param":"n"},"content":{"random":{}}}]}`, `prelude[0].size: param "n" is outside a def`},
		"param with resample":    {spec(`"d":{"params":{"n":1},"do":[{"insert":{"frame":"ping","count":{"param":"n","resample":"per_flow"}}}]}`, `[{"use":"d"}]`), "a param stands alone"},
		"bad overridden default": {spec(`"d":{"params":{"n":{"choice":[[1,0]]}},"do":[{"insert":{"frame":"ping","count":{"param":"n"}}}]}`, `[{"use":"d","with":{"n":1}}]`), "defs.d.params.n: choice weight 0 out of range"},
		"param without name":     {spec(`"d":{"do":[{"insert":{"frame":"ping","count":{"param":""}}}]}`, `[{"use":"d"}]`), "param needs a name"},
		"bad expansion":          {spec(`"d":`+ping, `[{"use":"d"},{"use":"d"},{"use":"d"},{"use":"d"},{"use":"d"}]`), "PINGs"},
	}
	for name, c := range cases {
		_, err := CompileJSON([]byte(c.spec), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

// A def is no new client feature: a spec's level is its expansion's.
func TestDefsLevel(t *testing.T) {
	p := compileSpec(t, `{"shaping":1,"defs":{"d":{"do":[{"drop":{}}]}},"rules":[{"on":{`+dgOut+`,"where":{"nth":3}},"do":[{"use":"d"}]}]}`)
	if p.Level() != levelRules {
		t.Fatalf("level %d", p.Level())
	}
}

// Expansion can't make a spec a client would refuse to parse.
func TestDefsExpandPastSpecCap(t *testing.T) {
	keep := strings.TrimSuffix(strings.Repeat(`{"reorder":{"field":"frames","order":"keep"}},`, capRuleSteps), ",")
	rules := strings.TrimSuffix(strings.Repeat(`{"on":{`+iniOut+`},"do":[{"use":"d"}]},`, capRules), ",")
	js := `{"shaping":1,"defs":{"d":{"do":[` + keep + `]}},"rules":[` + rules + `]}`
	if len(js) > capSpecBytes {
		t.Fatalf("the spec as written is %d bytes", len(js))
	}
	_, err := CompileJSON([]byte(js), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), `rules[11].do[0]: use "d": expands the spec past the 16384-byte cap`) {
		t.Fatalf("got %v", err)
	}
	// Expansion that stays within its budget can still take a large spec
	// past the cap; the canonical JSON is checked too.
	rules = strings.TrimSuffix(strings.Repeat(`{"on":{`+iniOut+`},"do":[{"use":"d"}]},`, 6), ",")
	js = `{"shaping":1,"test":"` + strings.Repeat("x", 9000) + `","defs":{"d":{"do":[` + keep + `]}},"rules":[` + rules + `]}`
	if len(js) > capSpecBytes {
		t.Fatalf("the spec as written is %d bytes", len(js))
	}
	_, err = CompileJSON([]byte(js), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "the canonical spec is") {
		t.Fatalf("got %v", err)
	}
}

// A large def used often is refused before expansion costs much: the rule
// cap comes first, and the byte budget stops the rest.
func TestDefsExpansionIsCheap(t *testing.T) {
	set := strings.TrimSuffix(strings.Repeat(`{"byte":0,"or":1},`, 400), ",")
	uses := strings.TrimSuffix(strings.Repeat(`{"use":"d"},`, capRuleSteps), ",")
	for _, nrules := range []int{capRules, capRules + 4} {
		rules := strings.TrimSuffix(strings.Repeat(`{"on":{`+dgOut+`},"do":[`+uses+`]},`, nrules), ",")
		js := `{"shaping":1,"defs":{"d":{"do":[{"inject":{"size":40,"content":{"random":{}},"set":[` + set + `]}}]}},"rules":[` + rules + `]}`
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := CompileJSON([]byte(js), CompileOptions{})
		runtime.ReadMemStats(&after)
		want := "expands the spec past"
		if nrules > capRules {
			want = fmt.Sprintf("rules: %d rules, over the cap of %d", nrules, capRules)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%d rules: got %v, want %q", nrules, err, want)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 8 {
			t.Fatalf("%d rules: compiling allocated %d MB before it refused: %v", nrules, mb, err)
		}
	}
}

// Params live only where a distribution does: raw JSON is never read for
// them, so an opaque test field compiles and a param written in one isn't
// a parameter.
func TestDefsParamsAreTyped(t *testing.T) {
	compileSpec(t, `{"shaping":1,"test":{"param":"x"}}`)
	_, err := CompileJSON([]byte(`{"shaping":1,"defs":{"d":{"params":{"q":16},"do":[{"inject":{"size":40,"content":{"dns_query":{"qtype":{"param":"q"}}}}}]}},
	  "rules":[{"on":{`+dgOut+`},"do":[{"use":"d","with":{"q":28}}]}]}`), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "params.q: declared but never used") {
		t.Fatalf("got %v", err)
	}
}

// A spec built in Go gets the same rule Parse applies: a param stands alone.
func TestDefsGoBuiltParam(t *testing.T) {
	one := int64(1)
	for _, d := range []Dist{{Param: "n", PerFlow: true}, {Param: "n", Fixed: &one}} {
		s := &Spec{Shaping: 1, Defs: map[string]DefSpec{"d": {
			Params: map[string]Dist{"n": {Fixed: &one}},
			Do:     []StepSpec{{Insert: &InsertSpec{Frame: "ping", Count: &d}}},
		}}}
		if _, err := Compile(s, CompileOptions{}); err == nil || !strings.Contains(err.Error(), "a param stands alone") {
			t.Fatalf("%+v: got %v", d, err)
		}
	}
}

// An error inside an expanded tree says where its steps came from.
func TestDefsErrorSpans(t *testing.T) {
	_, err := CompileJSON([]byte(`{"shaping":1,"defs":{"d":{"do":[{"inject":{"size":40,"content":{"random":{}}}},{"inject":{"size":40,"content":{"random":{}}}}]}},
	  "rules":[{"on":{`+dgOut+`},"do":[{"use":"d"},{"delay":{"ms":5}}]}]}`), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), `do[2]`) || !strings.Contains(err.Error(), `(after expanding defs: do[0] to do[1] are use "d" at rules[0].do[0])`) {
		t.Fatalf("got %v", err)
	}
}

// One use stops at the byte budget, partway through its params, however
// many large values they substitute.
func TestDefsBudgetWithinAUse(t *testing.T) {
	var ch []string
	for i := 0; i < 600; i++ {
		ch = append(ch, fmt.Sprintf("[%d,1]", i))
	}
	v := `{"param":"v"}`
	step := `{"inject":{"count":` + v + `,"gap_ms":` + v + `,"size":` + v + `,"content":{"random":{}}}}`
	body := strings.TrimSuffix(strings.Repeat(step+",", 30), ",")
	// The value is with's: a default is checked as a distribution up front,
	// while a use's value is sized, and capped, before it is ever compiled.
	js := `{"shaping":1,"defs":{"d":{"params":{"v":1},"do":[` + body + `]}},
	  "rules":[{"on":{` + dgOut + `},"do":[{"use":"d","with":{"v":{"choice":[` + strings.Join(ch, ",") + `]}}}]}]}`
	if len(js) > capSpecBytes {
		t.Fatalf("the spec as written is %d bytes", len(js))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := CompileJSON([]byte(js), CompileOptions{})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "expands the spec past") {
		t.Fatalf("got %v", err)
	}
	// Under 1 MiB with the budget checked per param; about 5 MiB when it is
	// checked only once the whole use is decoded.
	if n := after.TotalAlloc - before.TotalAlloc; n > 2<<20 {
		t.Fatalf("compiling allocated %d KiB before it refused", n>>10)
	}
}

// A def built in Go can't hang Compile with a cycle.
func TestDefsGoBuiltCycle(t *testing.T) {
	ss := []StepSpec{{Duplicate: &struct{}{}}}
	ss[0].Branches = [][]StepSpec{ss}
	s := &Spec{Shaping: 1, Defs: map[string]DefSpec{"d": {Do: ss}}}
	if _, err := Compile(s, CompileOptions{}); err == nil || !strings.Contains(err.Error(), "nested deeper than the cap") {
		t.Fatalf("got %v", err)
	}
}

// "messages" is reserved: Parse lets keys under it skip the snake_case rule.
func TestDefsReservedName(t *testing.T) {
	_, err := CompileJSON([]byte(`{"shaping":1,"defs":{"messages":{"do":[{"insert":{"frame":"ping"}}]}},"rules":[{"on":{`+iniOut+`},"do":[{"use":"messages"}]}]}`), CompileOptions{})
	if err == nil || !strings.Contains(err.Error(), "defs.messages: a name") {
		t.Fatalf("got %v", err)
	}
}

// A use is sized exactly, with values in place of placeholders: a long
// param name standing for a short value never counts against the budget.
func TestDefsBudgetIsExact(t *testing.T) {
	long := strings.Repeat("p", 32)
	body := strings.TrimSuffix(strings.Repeat(`{"pad":{"lead":{"param":"`+long+`"}}},`, capRuleSteps), ",")
	rules := strings.TrimSuffix(strings.Repeat(`{"on":{`+iniOut+`},"do":[{"use":"d"}]},`, capRules), ",")
	js := `{"shaping":1,"defs":{"d":{"params":{"` + long + `":0},"do":[` + body + `]}},"rules":[` + rules + `]}`
	compileSpec(t, js)
	d := DefSpec{Params: map[string]Dist{"n": {Uniform: &[2]int64{1, 9}}}}
	if err := json.Unmarshal([]byte(`[{"insert":{"frame":"ping","count":{"param":"n"}}},{"choose":[{"weight":1,"do":[{"pad":{"lead":{"param":"n"}}}]}]}]`), &d.Do); err != nil {
		t.Fatal(err)
	}
	sz, err := sizeDef(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []map[string]Dist{nil, {"n": {Choice: [][2]int64{{1, 1}, {300, 2}}}}} {
		got, _ := jsonSize((&expander{}).substitute(d, w))
		want := sz.body
		for k, v := range w {
			n, _ := jsonSize(v)
			want += sz.refs[k] * (n - sz.dflt[k])
		}
		if got != want {
			t.Fatalf("with %v: sized %d, expands to %d bytes", w, want, got)
		}
	}
	// Sizes are canonical JSON's, which doesn't escape HTML: a template
	// field named with 3,000 <s takes 3,000 bytes, not 18,000.
	lt := strings.Repeat("<", 3000)
	compileSpec(t, `{"shaping":1,"defs":{"d":{"do":[{"inject":{"size":40,"content":{"template":[{"name":"`+lt+`","bytes":4,"kind":"random"}]}}}]}},
	  "rules":[{"on":{`+dgOut+`},"do":[{"use":"d"}]}]}`)
	if n, _ := jsonSize(lt); n != len(lt)+2 {
		t.Fatalf("jsonSize escapes: %d", n)
	}
}

// A def's steps are copied exactly, so an empty list the author wrote is
// judged as it is in a rule, not dropped.
func TestDefsKeepEmptyLists(t *testing.T) {
	for do, want := range map[string]string{
		`[{"drop":{},"choose":[]}]`:                   "exactly one action",
		`[{"insert":{"frame":"ping"},"branches":[]}]`: "only duplicate takes branches",
	} {
		for _, form := range []string{
			`{"shaping":1,"rules":[{"on":{` + iniOut + `},"do":` + do + `}]}`,
			`{"shaping":1,"defs":{"d":{"do":` + do + `}},"rules":[{"on":{` + iniOut + `},"do":[{"use":"d"}]}]}`,
		} {
			if _, err := CompileJSON([]byte(form), CompileOptions{}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: got %v, want %q", form, err, want)
			}
		}
	}
}

// Decoding into a Dist that holds a value replaces it: no field of the
// earlier form survives next to the new one.
func TestDistDecodeReplaces(t *testing.T) {
	var d Dist
	for _, js := range []string{`{"uniform":[1,2],"resample":"per_flow"}`, `{"param":"n"}`, `7`, `{"choice":[[1,1]]}`} {
		if err := json.Unmarshal([]byte(js), &d); err != nil {
			t.Fatal(err)
		}
		var fresh Dist
		if err := json.Unmarshal([]byte(js), &fresh); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(d, fresh) {
			t.Fatalf("%s: decoded over a value gives %+v, not %+v", js, d, fresh)
		}
	}
}
