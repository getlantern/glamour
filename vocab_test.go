package glamour

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

func vocabSchema(t *testing.T, level int) map[string]any {
	t.Helper()
	b, err := Vocab(level)
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVocabLevels(t *testing.T) {
	for _, l := range []int{0, 1, LevelMax + 1} {
		if _, err := Vocab(l); err == nil {
			t.Errorf("level %d: no error", l)
		}
	}
	two, _ := Vocab(levelRules)
	if strings.Contains(string(two), uInitial) || strings.Contains(string(two), "tls.sni") {
		t.Error("level 2 mentions quic.initial vocabulary")
	}
	three, _ := Vocab(levelInitialRules)
	if !strings.Contains(string(three), `"rule_quic.initial"`) {
		t.Error("level 3 lacks quic.initial rules")
	}
	for _, w := range []string{`"tamper"`, `"ack"`, `"before_crypto"`, `"engine"`} {
		if strings.Contains(string(three), w) {
			t.Errorf("level 3 mentions %s", w)
		}
	}
	for _, e := range VocabEntries(levelRules) {
		if e.Level > levelRules || slices.Contains(e.Units, uInitial) {
			t.Errorf("level 2 lists %s with units %v", e.Name, e.Units)
		}
	}
}

// node follows a path of keys through the schema, resolving $refs.
func node(t *testing.T, s map[string]any, path ...string) map[string]any {
	t.Helper()
	n := s
	for _, k := range path {
		n = deref(t, s, n)
		next, ok := n[k].(map[string]any)
		if !ok {
			t.Fatalf("schema has no %v", path)
		}
		n = next
	}
	return deref(t, s, n)
}

func deref(t *testing.T, s, n map[string]any) map[string]any {
	t.Helper()
	for {
		r, ok := n["$ref"].(string)
		if !ok {
			return n
		}
		name := strings.TrimPrefix(r, "#/$defs/")
		n = s["$defs"].(map[string]any)[name].(map[string]any)
	}
}

func propNames(n map[string]any) []string {
	var out []string
	for k := range n["properties"].(map[string]any) {
		out = append(out, k)
	}
	return out
}

func jsonFields(v any) []string {
	var out []string
	t := reflect.TypeOf(v)
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out = append(out, name)
	}
	return out
}

func sameSet(t *testing.T, what string, got, want []string) {
	t.Helper()
	sort.Strings(got)
	sort.Strings(want)
	got, want = slices.Compact(got), slices.Compact(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: schema has %v, the Go type %v", what, got, want)
	}
}

// The schema names every field of every spec type a rule reaches, and no
// field they lack, so neither can change without the other.
func TestVocabCoversSpecTypes(t *testing.T) {
	s := vocabSchema(t, LevelMax)
	d := func(name string) map[string]any { return node(t, s, "$defs", name) }
	in := func(action string) map[string]any { return node(t, s, "$defs", action, "properties", action) }

	var on, where, step []string
	for _, u := range []string{uDatagram, uTimer, uInitial, uDNS, uTLS} {
		on = append(on, propNames(d("on_"+u))...)
		if u != uTimer && u != uDNS && u != uTLS {
			where = append(where, propNames(node(t, s, "$defs", "on_"+u, "properties", "where"))...)
		}
		for _, alt := range d("step_" + u)["oneOf"].([]any) {
			step = append(step, propNames(deref(t, s, alt.(map[string]any)))...)
		}
	}
	sameSet(t, "rule", propNames(d("rule_"+uDatagram)), jsonFields(RuleSpec{}))
	sameSet(t, "on", on, jsonFields(OnSpec{}))
	sameSet(t, "where", where, jsonFields(WhereSpec{}))
	sameSet(t, "step", step, jsonFields(StepSpec{}))
	// A def's body takes every action some unit's list takes.
	actions := func(name string) []string {
		var out []string
		for _, alt := range d(name)["oneOf"].([]any) {
			for _, k := range propNames(deref(t, s, alt.(map[string]any))) {
				if k != "branches" && k != "use" && k != "with" {
					out = append(out, k)
				}
			}
		}
		return out
	}
	var all []string
	for _, u := range []string{uDatagram, uTimer, uInitial, uDNS, uTLS} {
		all = append(all, actions("step_"+u)...)
	}
	sameSet(t, "def step", actions("step_any_in_def"), all)
	sameSet(t, "def", propNames(d("def")), jsonFields(DefSpec{}))
	sameSet(t, "inject", propNames(in("inject")), jsonFields(InjectSpec{}))
	sameSet(t, "set", propNames(node(t, s, "$defs", "inject", "properties", "inject", "properties", "set", "items")), jsonFields(BitEdit{}))
	sameSet(t, "delay", propNames(in("delay")), jsonFields(DelaySpec{}))
	sameSet(t, "choose", propNames(node(t, s, "$defs", "choose_"+uDatagram, "properties", "choose", "items")), jsonFields(ChoiceSpec{}))
	sameSet(t, "split", propNames(in("split")), jsonFields(SplitSpec{}))
	sameSet(t, "reorder", propNames(in("reorder")), jsonFields(ReorderSpec{}))
	sameSet(t, "split tls", propNames(node(t, s, "$defs", "split_tls", "properties", "split")), jsonFields(SplitSpec{}))
	sameSet(t, "segment", propNames(in("segment")), jsonFields(SegmentSpec{}))
	// quic.initial's and dns.query's forms of an action, together.
	inDNS := func(action string) map[string]any { return node(t, s, "$defs", action+"_dns", "properties", action) }
	var insert []string
	for _, f := range append(in("insert")["oneOf"].([]any), inDNS("insert")["oneOf"].([]any)...) {
		insert = append(insert, propNames(f.(map[string]any))...)
	}
	sameSet(t, "insert", insert, jsonFields(InsertSpec{}))
	sameSet(t, "tamper", append(propNames(in("tamper")), propNames(inDNS("tamper"))...), jsonFields(TamperSpec{}))
	sameSet(t, "pad", append(propNames(in("pad")), propNames(inDNS("pad"))...), jsonFields(PlaceSpec{}))
	sameSet(t, "encode", append(propNames(in("encode")), propNames(inDNS("encode"))...), jsonFields(EncodeSpec{}))
	sameSet(t, "option", propNames(node(t, inDNS("insert")["oneOf"].([]any)[1].(map[string]any), "properties", "options", "items")), jsonFields(OptionSpec{}))
	sameSet(t, "key", propNames(node(t, s, "properties", "key")), jsonFields(KeySpec{}))

	var content []string
	kinds := map[string]map[string]any{}
	for _, alt := range d("content")["oneOf"].([]any) {
		n := alt.(map[string]any)
		for _, k := range propNames(n) {
			content = append(content, k)
			kinds[k] = node(t, n, "properties", k)
		}
	}
	sameSet(t, "content", content, jsonFields(ContentSpec{}))
	sameSet(t, "quic_invalid_initial", propNames(kinds["quic_invalid_initial"]), jsonFields(InvalidInitialSpec{}))
	sameSet(t, "dns_query", propNames(kinds["dns_query"]), jsonFields(DNSQuerySpec{}))
	// A template's field is one branch per kind templates take, each with
	// the keys every field has (hex and choice have no width) and that
	// kind's own; together they are framing's keys less those of kinds
	// templates don't take (counter's).
	var field []string
	want := map[string][]string{
		"const": {"value", "mask"}, "random": nil, "timestamp": {"unit", "epoch"},
		"length": {"of", "adjust", "varint"}, "tag": nil,
		"hex": {"hex"}, "choice": {"options"},
	}
	for _, alt := range node(t, kinds["template"], "items")["oneOf"].([]any) {
		br := alt.(map[string]any)
		kind := node(t, br, "properties", "kind")["const"].(string)
		extra, ok := want[kind]
		if !ok {
			t.Fatalf("template field kind %q isn't one templates take", kind)
		}
		delete(want, kind)
		common := []string{"name", "bytes", "bits", "le", "kind"}
		if kind == "hex" || kind == "choice" {
			common = []string{"name", "kind"}
		}
		sameSet(t, "template field "+kind, propNames(br), append(common, extra...))
		field = append(field, propNames(br)...)
	}
	if len(want) > 0 {
		t.Fatalf("template field kinds missing: %v", want)
	}
	slices.Sort(field)
	sameSet(t, "template field", slices.Compact(field), slices.DeleteFunc(jsonFields(FieldSpec{}), func(f string) bool { return f == "start" || f == "step" || f == "advance" }))

	// A distribution's object forms, and a spec's top level, which the
	// schema covers only for rules.
	var forms []string
	for _, alt := range d("dist")["oneOf"].([]any) {
		if n, ok := alt.(map[string]any); ok && n["properties"] != nil {
			forms = append(forms, propNames(n)...)
		}
	}
	sameSet(t, "dist", forms, []string{"uniform", "choice", "normal", "resample"})
	sameSet(t, "normal", propNames(node(t, d("dist")["oneOf"].([]any)[3].(map[string]any), "properties", "normal")), jsonFields(NormalSpec{}))
	top := propNames(s)
	for _, k := range top {
		if !slices.Contains(jsonFields(Spec{}), k) {
			t.Errorf("schema top level has %q, which Spec lacks", k)
		}
	}
	sameSet(t, "top", top, []string{"shaping", "name", "key", "rules", "defs"})
}

// rangeProbes put a value where each ranged distribution goes.
var rangeProbes = []struct {
	key    string
	lo, hi int64
	spec   string // %d is the value
	// zeroAbsent says a 0 just below the range means absent, which
	// glamour never writes, rather than an error.
	zeroAbsent bool
	// build, when set, writes the rule instead of spec.
	build func(v int64) string
}{
	{"p", 0, 100, `{"on":{` + dgOut + `,"p":%d},"do":[{"drop":{}}]}`, false, nil},
	{"every_packets", 1, maxEveryPackets, `{"on":{` + dgOut + `,"where":{"every_packets":%d}},"do":[{"drop":{}}]}`, false, nil},
	{"after_idle_ms", 1, maxTriggerMS, `{"on":{` + dgOut + `,"where":{"after_idle_ms":%d}},"do":[{"drop":{}}]}`, false, nil},
	{"periodic_ms", capMinPeriodicMS, maxTriggerMS, `{"on":{"periodic_ms":%d,"while_active_ms":1000},"do":[{"inject":{"size":30,"content":{"random":{}}}}]}`, false, nil},
	{"count", 0, capPreludePerTrigger, `{"on":{` + dgOut + `},"do":[{"inject":{"count":%d,"size":30,"content":{"random":{}}}}]}`, false, nil},
	{"gap_ms", 0, capGapMS, `{"on":{` + dgOut + `},"do":[{"inject":{"gap_ms":%d,"size":30,"content":{"random":{}}}}]}`, false, nil},
	{"size", 1, capWire, `{"on":{` + dgOut + `},"do":[{"inject":{"size":%d,"content":{"random":{}}}}]}`, false, nil},
	{"ms", 0, capGapMS, `{"on":{` + dgOut + `},"do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":%d}}]]}]}`, false, nil},
	{"pieces", 1, maxRulePieces, `{"on":{` + iniOut + `},"do":[{"split":{"field":"crypto","pieces":%d}}]}`, false, nil},
	{"count", 0, capInitialPings, `{"on":{` + iniOut + `},"do":[{"insert":{"frame":"ping","count":%d}}]}`, false, nil},
	{"lead", 0, capInitialPad, `{"on":{` + iniOut + `},"do":[{"pad":{"lead":%d}}]}`, false, nil},
	{"between", 0, capInitialPad, `{"on":{` + iniOut + `},"do":[{"pad":{"between":%d}}]}`, false, nil},
	{"width", 1, 8, `{"on":{` + iniOut + `},"do":[{"encode":{"field":"crypto.offset","width":%d}}]}`, false, nil},
	{"while_active_ms", 1, capWhileActiveMS, `{"on":{"periodic_ms":2000,"while_active_ms":%d},"do":[{"inject":{"size":30,"content":{"random":{}}}}]}`, false, nil},
	{"size_fallback", 1, capWire, `{"on":{` + dgOut + `},"do":[{"inject":{"size":"match_next","size_fallback":%d,"content":{"random":{}}}}]}`, true, nil},
	{"byte", 0, capWire - 1, `{"on":{` + dgOut + `},"do":[{"inject":{"size":30,"content":{"random":{}},"set":[{"byte":%d,"or":1}]}}]}`, false, nil},
	{"or", 0, 255, `{"on":{` + dgOut + `},"do":[{"inject":{"size":30,"content":{"random":{}},"set":[{"byte":0,"or":%d}]}}]}`, false, nil},
	{"and", 0, 255, `{"on":{` + dgOut + `},"do":[{"inject":{"size":30,"content":{"random":{}},"set":[{"byte":0,"and":%d}]}}]}`, false, nil},
	{"xor", 0, 255, `{"on":{` + dgOut + `},"do":[{"inject":{"size":30,"content":{"random":{}},"set":[{"byte":0,"xor":%d}]}}]}`, false, nil},
	{"weight", 1, 1000, `{"on":{` + dgOut + `},"do":[{"choose":[{"weight":%d,"do":[]},{"weight":1,"do":[]}]}]}`, false, nil},
	{"bytes", 1, 8, `{"on":{` + dgOut + `},"do":[{"inject":{"size":40,"content":{"template":[{"name":"a","bytes":%d,"kind":"const","value":0}]}}}]}`, false, nil},
	{"bytes", 1, maxTemplateRun, `{"on":{` + dgOut + `},"do":[{"inject":{"size":300,"content":{"template":[{"name":"a","bytes":%d,"kind":"random"}]}}}]}`, false, nil},
	{"bytes", 4, 8, `{"on":{` + dgOut + `},"do":[{"inject":{"size":40,"content":{"template":[{"name":"t","bytes":%d,"kind":"tag"}]}}}]}`, false, nil},
	{"bits", 1, 64, "", false, func(v int64) string {
		// A template's fields fill whole bytes, so another field rounds up.
		fill := ""
		if r := (8 - v%8) % 8; r > 0 && v >= 1 && v <= 64 {
			fill = fmt.Sprintf(`,{"name":"b","bits":%d,"kind":"random"}`, r)
		}
		return fmt.Sprintf(`{"on":{`+dgOut+`},"do":[{"inject":{"size":40,"content":{"template":[{"name":"a","bits":%d,"kind":"random"}%s]}}}]}`, v, fill)
	}},
	{"dcid_len", 0, 20, `{"on":{` + dgOut + `},"do":[{"inject":{"size":100,"content":{"quic_invalid_initial":{"version":"reserved_random","dcid_len":%d}}}}]}`, false, nil},
	{"scid_len", 0, 20, `{"on":{` + dgOut + `},"do":[{"inject":{"size":100,"content":{"quic_invalid_initial":{"version":"reserved_random","scid_len":%d}}}}]}`, false, nil},
	{"qtype", 1, 65535, `{"on":{` + dgOut + `},"do":[{"inject":{"content":{"dns_query":{"names":["a.example"],"qtype":%d}}}}]}`, false, nil},
	{"span", 1, maxEveryPackets, `{"on":{` + dgOut + `,"where":{"nth":%d}},"do":[{"drop":{}}]}`, false, nil},
	{"largest", fakeACKMin, 1<<30 - 1, `{"on":{` + iniOut + `},"do":[{"insert":{"frame":"ack","largest":%d}}]}`, false, nil},
	{"ranges", 0, 4, `{"on":{` + iniOut + `},"do":[{"insert":{"frame":"ack","largest":70000,"ranges":%d}}]}`, false, nil},
	{"offset", 0, maxCryptoOffset - 1, "", false, func(v int64) string {
		// A decoy below 8192 needs room for its tag; one above may be a byte.
		size := 1
		if v < decoyOffsetMin {
			size = 8
		}
		return fmt.Sprintf(`{"on":{`+iniOut+`},"do":[{"insert":{"frame":"crypto","offset":%d,"size":%d}}]}`, v, size)
	}},
	{"size", 1, capDecoySize, `{"on":{` + iniOut + `},"do":[{"insert":{"frame":"crypto","offset":9000,"size":%d}}]}`, false, nil},
	{"value", 1, 3, `{"on":{` + iniOut + `},"do":[{"tamper":{"field":"header.reserved_bits","value":%d}}]}`, false, nil},
	// dns.query's.
	{"count", 1, capDNSQuestions, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"question","copy":"pointer","count":%d}}]}`, false, nil},
	{"type", 0, 65535, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"question","copy":"pointer","type":%d}}]}`, false, nil},
	{"class", 0, 65535, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"question","copy":"pointer","class":%d}}]}`, false, nil},
	{"udp_size", 0, 65535, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"opt","udp_size":%d}}]}`, false, nil},
	{"version", 0, 255, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"opt","version":%d}}]}`, false, nil},
	{"code", 0, 65535, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"opt","options":[{"code":%d}]}}]}`, false, nil},
	{"size", 0, capDNSOptSize, `{"on":{` + dnsOut + `},"do":[{"insert":{"record":"opt","options":[{"code":10,"size":%d}]}}]}`, false, nil},
	{"chain", 1, capDNSChain, `{"on":{` + dnsOut + `},"do":[{"encode":{"field":"question.name","chain":%d}}]}`, false, nil},
	{"value", 0, 65535, `{"on":{` + dnsOut + `},"do":[{"tamper":{"field":"header.flags","value":%d}}]}`, false, nil},
	{"trail", 1, capDNSTrail, `{"on":{` + dnsOut + `},"do":[{"pad":{"trail":%d}}]}`, false, nil},
	// tls.client_hello's.
	{"pieces", 2, capTLSRecords, `{"on":{` + tlsOut + `},"do":[{"split":{"field":"records","pieces":%d}}]}`, false, nil},
	{"pieces", 2, capTLSWrites, `{"on":{` + tlsOut + `},"do":[{"segment":{"pieces":%d}}]}`, false, nil},
	{"delay_ms", 0, capGapMS, `{"on":{` + tlsOut + `},"do":[{"segment":{"pieces":2,"delay_ms":%d}}]}`, false, nil},
}

const tlsOut = `"unit":"tls.client_hello","dir":"out"`

// Each range the schema gives compiles at its ends and fails just past them,
// and every range in the schema has a probe.
func TestVocabRanges(t *testing.T) {
	probed := map[string]bool{}
	for _, p := range rangeProbes {
		compiles := func(rule string, v int64) error {
			r := fmt.Sprintf(rule, v)
			if p.build != nil {
				r = p.build(v)
			}
			// A key, which a low decoy's tag needs; others just ignore it.
			_, err := CompileJSON([]byte(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"v"},"rules":[`+r+`]}`), CompileOptions{})
			return err
		}
		probed[fmt.Sprintf("%s %d %d", p.key, p.lo, p.hi)] = true
		for _, v := range []int64{p.lo, p.hi} {
			if err := compiles(p.spec, v); err != nil {
				t.Errorf("%s = %d: %v", p.key, v, err)
			}
		}
		for _, v := range []int64{p.lo - 1, p.hi + 1} {
			if v == 0 && p.zeroAbsent {
				continue
			}
			if compiles(p.spec, v) == nil {
				t.Errorf("%s = %d compiles, outside [%d, %d]", p.key, v, p.lo, p.hi)
			}
		}
	}
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			if r, ok := x["x-glamour-range"].([]any); ok {
				k := fmt.Sprintf("%s %d %d", key, int64(r[0].(float64)), int64(r[1].(float64)))
				if !probed[k] {
					t.Errorf("no probe for the range %s", k)
				}
			}
			for k, c := range x {
				switch k {
				case "oneOf", "anyOf", "allOf", "items", "prefixItems", "if", "then", "not":
					walk(key, c) // a combinator: the range is still key's
				default:
					walk(k, c)
				}
			}
		case []any:
			for _, c := range x {
				walk(key, c)
			}
		}
	}
	walk("", vocabSchema(t, LevelMax))
}

// vocabExamples hold each entry in a rule on each unit: those it lists must
// compile, at the entry's level or its unit's, and the others must not.
var vocabExamples = map[string]func(unit string) string{
	"flow_start":    where(`{"flow_start":true}`),
	"client_hello":  where(`{"client_hello":true}`),
	"every_packets": where(`{"every_packets":3}`),
	"after_idle_ms": where(`{"after_idle_ms":500}`),
	"nth":           where(`{"nth":[1,2]}`),
	"carries":       where(`{"carries":"client_hello"}`),
	"p": func(u string) string {
		return ruleOn(u, `,"p":50`, stepFor(u))
	},
	"inject":    stepRule(`{"inject":{"size":30,"content":{"random":{}}}}`),
	"duplicate": stepRule(`{"duplicate":{}}`),
	"drop":      stepRule(`{"drop":{}}`),
	"delay": func(u string) string {
		if u == uDatagram {
			return ruleOn(u, "", `{"duplicate":{},"branches":[[],[{"delay":{"ms":5}}]]}`)
		}
		return ruleOn(u, "", stepFor(u)+`,{"delay":{"ms":5}}`)
	},
	"choose": func(u string) string {
		return ruleOn(u, "", `{"choose":[{"weight":1,"do":[`+stepFor(u)+`]},{"weight":2,"do":[]}]}`)
	},
	"split":                onTLS(stepRule(`{"split":{"field":"crypto","pieces":2}}`), `{"split":{"field":"records","pieces":2}}`),
	"segment":              stepRule(`{"segment":{"pieces":3,"at":["tls.sni.middle"],"delay_ms":10}}`),
	"tls.sni.start":        stepRule(`{"split":{"field":"records","pieces":2,"at":["tls.sni.start"]}}`),
	"tls.extensions.start": stepRule(`{"segment":{"pieces":2,"at":["tls.extensions.start"]}}`),
	"reorder":              stepRule(`{"reorder":{"field":"crypto","order":"reverse"}}`),
	"insert":               perUnit(`{"insert":{"frame":"ping"}}`, `{"insert":{"record":"question","copy":"pointer"}}`),
	"pad":                  perUnit(`{"pad":{"lead":4}}`, `{"pad":{"trail":4}}`),
	"encode":               perUnit(`{"encode":{"field":"crypto.length","width":2}}`, `{"encode":{"field":"question.name","chain":3}}`),
	"question":             stepRule(`{"insert":{"record":"question","name":"example.com","type":16,"class":3,"count":2}}`),
	"opt":                  stepRule(`{"insert":{"record":"opt","udp_size":4096,"do":true,"options":[{"code":10,"size":8}]}}`),
	"question.name":        stepRule(`{"encode":{"field":"question.name","chain":12,"via":"answer"}}`),
	"header.dns":           stepRule(`{"tamper":{"field":"header.flags","op":"or","value":512}}`),
	"tls.sni.middle":       onTLS(stepRule(`{"split":{"field":"crypto","pieces":2,"at":["tls.sni.middle"]}}`), `{"split":{"field":"records","pieces":2,"at":["tls.sni.middle"]}}`),
	"ping":                 stepRule(`{"insert":{"frame":"ping","count":2}}`),
	"ack":                  stepRule(`{"insert":{"frame":"ack","largest":70000}}`),
	"crypto":               stepRule(`{"insert":{"frame":"crypto","offset":9000,"size":4}}`),
	"low_decoy_offset":     stepRule(`{"insert":{"frame":"crypto","offset":100,"size":8}}`),
	"tamper":               perUnit(`{"tamper":{"field":"header.reserved_bits","op":"or","value":2}}`, `{"tamper":{"field":"header.qdcount","value":3}}`),
	"header.reserved_bits": stepRule(`{"tamper":{"field":"header.reserved_bits","value":1}}`),
	"before_crypto":        stepRule(`{"insert":{"frame":"ping","at":"before_crypto"}}`),
	"after_crypto":         stepRule(`{"insert":{"frame":"ping","at":"after_crypto"}}`),

	"random":               content(`{"random":{}}`, 40),
	"hex":                  content(`{"hex":"0x0102"}`, 0),
	"template":             content(`{"template":[{"name":"a","bytes":2,"kind":"random"},{"name":"t","bytes":8,"kind":"tag"}]}`, 40),
	"quic_invalid_initial": content(`{"quic_invalid_initial":{"version":"reserved_random","dcid_len":8,"scid_len":8}}`, 100),
	"dns_query":            content(`{"dns_query":{"names":["example.com"]}}`, 0),
	"stun_binding_request": content(`{"stun_binding_request":{}}`, 0),
	"utp_syn":              content(`{"utp_syn":{}}`, 0),
}

func ruleOn(unit, extra, do string) string {
	if unit == uTimer {
		return `{"on":{"periodic_ms":2000,"while_active_ms":5000` + extra + `},"do":[` + do + `]}`
	}
	return `{"on":{"unit":"` + unit + `","dir":"out"` + extra + `},"do":[` + do + `]}`
}

// stepFor is a step every unit takes.
func stepFor(u string) string {
	if u == uInitial {
		return `{"insert":{"frame":"ping"}}`
	}
	if u == uDNS {
		return `{"encode":{"field":"question.name","case":"random"}}`
	}
	if u == uTLS {
		return `{"segment":{"pieces":2}}`
	}
	return `{"inject":{"size":30,"content":{"random":{}}}}`
}

// onTLS is an action's example with another step for tls.client_hello,
// where the action takes other keys.
func onTLS(other func(string) string, tls string) func(string) string {
	return func(u string) string {
		if u == uTLS {
			return ruleOn(u, "", tls)
		}
		return other(u)
	}
}

func where(w string) func(string) string {
	return func(u string) string {
		if u == uTimer {
			return `{"on":{"periodic_ms":2000,"while_active_ms":5000,"where":` + w + `},"do":[` + stepFor(u) + `]}`
		}
		return ruleOn(u, `,"where":`+w, stepFor(u))
	}
}

func stepRule(step string) func(string) string {
	return func(u string) string { return ruleOn(u, "", step) }
}

// perUnit is an action's example, one step for quic.initial (and any
// other unit) and another for dns.query, where the action takes other
// keys.
func perUnit(step, dns string) func(string) string {
	return func(u string) string {
		if u == uDNS {
			return ruleOn(u, "", dns)
		}
		return ruleOn(u, "", step)
	}
}

func content(c string, size int) func(string) string {
	return func(u string) string {
		in := `{"inject":{"content":` + c
		if size > 0 {
			in += fmt.Sprintf(`,"size":%d`, size)
		}
		return ruleOn(u, "", in+`}}`)
	}
}

func TestVocabEntriesCompile(t *testing.T) {
	units := []string{uDatagram, uTimer, uInitial, uDNS, uTLS}
	for _, e := range VocabEntries(LevelMax) {
		ex, ok := vocabExamples[e.Name]
		if !ok {
			if e.Kind != "unit" && e.Kind != "event" && e.Kind != "reuse" {
				t.Errorf("%s: no example", e.Name)
			}
			continue
		}
		for _, u := range units {
			js := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"vocab"},"rules":[` + ex(u) + `]}`
			p, err := CompileJSON([]byte(js), CompileOptions{})
			listed := slices.Contains(e.Units, u)
			switch {
			case listed && err != nil:
				t.Errorf("%s on %s: %v", e.Name, u, err)
			case !listed && err == nil:
				t.Errorf("%s on %s compiles, though the entry doesn't list it", e.Name, u)
			case listed && p.Level() != max(e.Level, unitLevel(u)):
				t.Errorf("%s on %s: level %d, the entry says %d", e.Name, u, p.Level(), max(e.Level, unitLevel(u)))
			}
		}
	}
	for name := range vocabExamples {
		if !slices.ContainsFunc(vocabEntries, func(e VocabEntry) bool { return e.Name == name }) {
			t.Errorf("example for %s, which has no entry", name)
		}
	}
}

// Below levelFormatTail the template schema has none of its elements, so a
// client that predates them is never sent one.
func TestVocabTemplateTailLevel(t *testing.T) {
	five, err := Vocab(levelLowDecoys)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`"options"`, `"mask"`, `"varint"`, `"rest"`} {
		if strings.Contains(string(five), w) {
			t.Errorf("level 5's vocab has %s", w)
		}
	}
	six, _ := Vocab(levelFormatTail)
	for _, w := range []string{`"options"`, `"mask"`, `"varint"`, `"rest"`} {
		if !strings.Contains(string(six), w) {
			t.Errorf("level 6's vocab lacks %s", w)
		}
	}
}
