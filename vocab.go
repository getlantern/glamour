package glamour

import (
	"encoding/json"
	"fmt"
	"slices"
)

// maxRulePieces is the most pieces a split can draw and still compile:
// split checks 1–8, but each piece beyond the first may cost a CRYPTO frame
// header, and 8 pieces' seven headers pass the growth cap on their own.
const maxRulePieces = capInitialGrowth/maxCryptoFrameHdr + 1

// decoyFloor is the lowest decoy offset a level allows.
func decoyFloor(level int) int64 {
	if level >= levelLowDecoys {
		return 0
	}
	return decoyOffsetMin
}

// LevelMax is the highest client level this build compiles to.
const LevelMax = levelStream

// VocabEntry is one entry of the rule grammar's vocabulary (§17.3): a unit,
// a timer event, a trigger predicate, an action, a frame insert adds, a
// field tamper changes, a symbolic position, an inject content kind, or
// defs.
type VocabEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Level is the client level the entry was added in.
	Level int `json:"level"`
	// Units are those the entry applies to; periodic_ms stands for a timer
	// rule, which carries no unit.
	Units []string `json:"units,omitempty"`
	// Class is client_only (a stock QUIC stack accepts it) or engine (the
	// server's normalizer undoes it, §17.4 item 7), for actions, insert's
	// frames and tamper's fields. insert's class is its frame's, and other
	// kinds take the class of the action that uses them.
	Class string `json:"class,omitempty"`
	// Fit is exact (the tree fails when it doesn't fit) or trimmable (its
	// draws shrink to the room), for actions that grow a unit.
	Fit string `json:"fit,omitempty"`
	// Bound is the worst case the compiler counts for the entry.
	Bound string `json:"bound,omitempty"`
	Doc   string `json:"doc"`
}

const (
	uDatagram = "quic.datagram"
	uDNS      = "dns.query"
	uTLS      = "tls.client_hello"
	uInitial  = "quic.initial"
	uTimer    = "periodic_ms"
)

var vocabEntries = []VocabEntry{
	{Name: uDatagram, Kind: "unit", Level: levelRules, Doc: "each datagram the client sends, after preludes and any initial rewrite; dir out"},
	{Name: uInitial, Kind: "unit", Level: levelInitialRules, Doc: "each client QUIC Initial, decrypted to its frames and sealed again; dir out"},
	{Name: uTimer, Kind: "event", Level: levelRules, Doc: "a timer rule: fires every periodic_ms while the flow carried traffic within while_active_ms, and carries no unit"},
	{Name: uDNS, Kind: "unit", Level: levelDNS, Doc: "each of the client's own plaintext DNS queries, a stub query of one question and at most an OPT record, which a DNSShaper reshapes; dir out, and p (§17.6)"},
	{Name: uTLS, Kind: "unit", Level: levelTLS, Doc: "the ClientHello a TLS-over-TCP stack writes first, which WrapStream reframes into records and cuts into TCP writes without changing it, so the handshake transcript holds; dir out, and p (§17.6)"},

	{Name: "flow_start", Kind: "predicate", Level: levelRules, Units: []string{uDatagram}, Doc: "the flow's first unit"},
	{Name: "client_hello", Kind: "predicate", Level: levelRules, Units: []string{uDatagram}, Doc: "a datagram that may carry a ClientHello (§3.1)"},
	{Name: "every_packets", Kind: "predicate", Level: levelRules, Units: []string{uDatagram}, Doc: "every n-th unit, n drawn after each match"},
	{Name: "after_idle_ms", Kind: "predicate", Level: levelRules, Units: []string{uDatagram}, Doc: "the unit that resumes a flow idle this long"},
	{Name: "nth", Kind: "predicate", Level: levelRules, Units: []string{uDatagram, uInitial}, Doc: "units whose 1-based position among those QUIC wrote is in [lo, hi]"},
	{Name: "carries", Kind: "predicate", Level: levelInitialRules, Units: []string{uInitial}, Doc: "client_hello: the Initial holds the ClientHello's complete 4-byte header at stream offset 0"},
	{Name: "p", Kind: "predicate", Level: levelRules, Units: []string{uDatagram, uInitial, uTimer, uDNS, uTLS}, Doc: "the percent chance the rule fires; a failed draw passes the unit to the next rule"},

	{Name: "inject", Kind: "action", Level: levelRules, Units: []string{uDatagram, uTimer}, Class: "client_only", Fit: "exact",
		Bound: "units: count, at most 16 injected per tree; blocking: count × gap_ms, with the rest of the write's, at most 200 ms",
		Doc:   "sends extra datagrams before or after the unit, built as a prelude's (§3.1); they skip framing"},
	{Name: "duplicate", Kind: "action", Level: levelRules, Units: []string{uDatagram}, Class: "client_only", Fit: "exact",
		Bound: "outputs: its two lists' outputs summed, at most 8 per unit",
		Doc:   "sends the unit twice; branches holds a step list per output, the original first"},
	{Name: "drop", Kind: "action", Level: levelRules, Units: []string{uDatagram}, Class: "client_only", Fit: "exact",
		Bound: "outputs: 0", Doc: "sends nothing for this output; ends its list"},
	{Name: "delay", Kind: "action", Level: levelRules, Units: []string{uDatagram}, Class: "client_only", Fit: "exact",
		Bound: "blocking: ms, with the rest of the write's, at most 200 ms",
		Doc:   "holds a unit a rule created, never one QUIC wrote"},
	{Name: "choose", Kind: "action", Level: levelRules, Units: []string{uDatagram, uInitial, uTimer, uDNS, uTLS}, Class: "client_only", Fit: "exact",
		Bound: "its costliest choice", Doc: "runs one of 2–8 step lists, picked by weight; ends its list"},
	{Name: "split", Kind: "action", Level: levelInitialRules, Units: []string{uInitial, uTLS}, Class: "client_only", Fit: "exact",
		Bound: "quic.initial growth: 5 bytes per CRYPTO frame beyond QUIC's, up to pieces − 1; an SNI cut adds one more only when earlier splits already reach that count; at most 32 bytes per tree. tls.client_hello: 2–8 records, 5 bytes of header each",
		Doc:   "cuts the CRYPTO data into pieces; frames already there count, and an at position adds a cut there. On tls.client_hello (field records), reframes the ClientHello into pieces TLS records, cut at the at positions where it has them and random others for the rest; a path takes one split"},
	{Name: "segment", Kind: "action", Level: levelTLS, Units: []string{uTLS}, Class: "client_only", Fit: "exact",
		Bound: "2–16 writes; blocking: (pieces − 1) × delay_ms, at most 200 ms",
		Doc:   "cuts the ClientHello, after any split, into pieces TCP writes at the at positions where it has them and random others for the rest, waiting delay_ms between them, with TCP_NODELAY set where the connection allows; best effort, as the kernel may coalesce writes. A path takes one segment"},
	{Name: "reorder", Kind: "action", Level: levelInitialRules, Units: []string{uInitial}, Class: "client_only", Fit: "exact",
		Bound: "none", Doc: "keeps, reverses or shuffles the CRYPTO frames among their positions, or every frame"},
	{Name: "insert", Kind: "action", Level: levelInitialRules, Units: []string{uInitial, uDNS},
		Bound: "its frame's or record's", Doc: "inserts a frame at a position, or on dns.query a record; its class and fit are its frame's or record's"},
	{Name: "question", Kind: "record", Level: levelDNS, Units: []string{uDNS}, Class: "client_only", Fit: "exact",
		Bound: "growth: per question 6 bytes as a pointer, the name's length + 4 spelled out (at most 2 such copies per tree) or a named name's + 4; 1–4 per insert",
		Doc:   "extra questions after the query's own: its name again as a compression pointer (copy pointer) or spelled out (copy labels), or another name; type and class default to the query's"},
	{Name: "opt", Kind: "record", Level: levelDNS, Units: []string{uDNS}, Class: "client_only", Fit: "exact",
		Bound: "growth: 11 bytes, and 4 + size per option, at most 4 options",
		Doc:   "an EDNS0 OPT record in the additional section, after any the query has: udp_size, version, do, and options of random content"},
	{Name: "ping", Kind: "frame", Level: levelInitialRules, Units: []string{uInitial}, Class: "client_only", Fit: "exact",
		Bound: "growth: 1 byte per PING, at most 4 PINGs per tree", Doc: "count PING frames, each at its own drawn position when random"},
	{Name: "ack", Kind: "frame", Level: levelEngineRules, Units: []string{uInitial}, Class: "engine", Fit: "exact",
		Bound: "growth: 16 bytes; at most 1 per tree",
		Doc:   "a fake ACK whose Largest Acknowledged, 65536 or more, no Initial packet number reaches, so the normalizer strips it"},
	{Name: "crypto", Kind: "frame", Level: levelEngineRules, Units: []string{uInitial}, Class: "engine", Fit: "trimmable",
		Bound: "reserves the 32-byte growth cap and spends the Initial's PADDING; at most 2 per tree, left out latest first when the room is short",
		Doc:   "a decoy CRYPTO frame at offset 8192 or more (0 or more from low_decoy_offset's level), moved past the ClientHello's end and other decoys, only in the Initial carrying the ClientHello's header; the normalizer strips it"},
	{Name: "low_decoy_offset", Kind: "range", Level: levelLowDecoys, Units: []string{uInitial}, Class: "engine",
		Doc: "insert crypto's offset may fall below 8192, so a decoy sits just past the ClientHello. Such a decoy carries an 8-byte keyed tag, so the spec needs a key and the decoy random fill of 8 bytes or more, or client_hello; only a server that checks the tag strips it (§17.5)"},
	{Name: "pad", Kind: "action", Level: levelInitialRules, Units: []string{uInitial, uDNS}, Class: "client_only", Fit: "trimmable",
		Bound: "quic.initial: reserves the 32-byte growth cap, and draws shrink to the room; dns.query: trail bytes, 1–64",
		Doc:   "places PADDING before the first frame and between later ones, each draw belonging to the frame it precedes; on dns.query, random bytes after the message (trail)"},
	{Name: "encode", Kind: "action", Level: levelInitialRules, Units: []string{uInitial, uDNS}, Class: "client_only", Fit: "trimmable",
		Bound: "quic.initial: reserves the 32-byte growth cap, and widths drop, latest frame first, to the room; dns.query: a chain adds 2 bytes per pointer, and 16 for via answer",
		Doc:   "writes each CRYPTO frame's offset or length varint at a drawn width of 1, 2, 4 or 8 bytes; on dns.query, writes question.name in a random case per letter (0x20) or as a chain of compression pointers"},
	{Name: "question.name", Kind: "field", Level: levelDNS, Units: []string{uDNS}, Class: "client_only",
		Doc: "the query's own name: encode case random draws each letter's case; encode chain, 1–16, writes it as that many compression pointers in a row ending at its labels, placed after the records, and via answer starts the chain from a synthetic A record's name"},

	{Name: "tamper", Kind: "action", Level: levelEngineRules, Units: []string{uInitial, uDNS}, Class: "engine", Fit: "exact",
		Bound: "none", Doc: "sets, ORs or XORs a header field; its class is the field's"},
	{Name: "header.dns", Kind: "field", Level: levelDNS, Units: []string{uDNS}, Class: "client_only",
		Doc: "a DNS header's flags, qdcount, ancount, nscount or arcount (as header.flags and so on), set after the records are counted, so the counts may disagree with them; never the ID"},
	{Name: "header.reserved_bits", Kind: "field", Level: levelEngineRules, Units: []string{uInitial}, Class: "engine",
		Doc: "the long header's two reserved bits, which a real Initial sends as zero, so the normalizer clears them; tamper takes values 1–3"},

	{Name: "tls.sni.middle", Kind: "position", Level: levelInitialRules, Units: []string{uInitial, uTLS},
		Doc: "inside the ClientHello's server_name, when this unit carries it; split.at takes it once, and on tls.client_hello segment.at too"},
	{Name: "tls.sni.start", Kind: "position", Level: levelTLS, Units: []string{uTLS},
		Doc: "before the ClientHello's server_name extension; split.at and segment.at take it once"},
	{Name: "tls.extensions.start", Kind: "position", Level: levelTLS, Units: []string{uTLS},
		Doc: "before the ClientHello's extensions' length; split.at and segment.at take it once"},
	{Name: "before_crypto", Kind: "position", Level: levelEngineRules, Units: []string{uInitial},
		Doc: "insert.at: before the first CRYPTO frame, or at the end without one; a decoy's default"},
	{Name: "after_crypto", Kind: "position", Level: levelEngineRules, Units: []string{uInitial},
		Doc: "insert.at: after the last CRYPTO frame, or at the end without one"},

	{Name: "random", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: "random bytes; needs a size"},
	{Name: "hex", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: "fixed bytes; the size is theirs"},
	{Name: "template", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer},
		Doc: "random bytes with fields of the kinds " + templateKinds() + "; a tag needs the spec's key, and the server recognises the datagram"},
	{Name: "quic_invalid_initial", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: "a long-header Initial with an unused version; needs a size or match_next"},
	{Name: "dns_query", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: "a DNS query for 1–16 names; the size is its own"},
	{Name: "stun_binding_request", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: fmt.Sprintf("a %d-byte STUN Binding Request", builtinLayouts[cSTUN].hdrLen)},
	{Name: "utp_syn", Kind: "content", Level: levelRules, Units: []string{uDatagram, uTimer}, Doc: fmt.Sprintf("a %d-byte uTP SYN", builtinLayouts[cUTPSyn].hdrLen)},

	{Name: "defs", Kind: "reuse", Level: levelRules,
		Bound: "16 defs, 8 params each; an expansion counts toward its rule's caps and the 16 KiB spec size",
		Doc:   "named step lists; a step {use, with} expands one at compile time, so clients receive the expansion; every def must be used"},
}

// VocabEntries lists the vocabulary entries at a client level, each with
// the units it applies to at that level.
func VocabEntries(level int) []VocabEntry {
	var out []VocabEntry
	for _, e := range vocabEntries {
		if e.Level > level {
			continue
		}
		var units []string
		for _, u := range e.Units {
			if unitLevel(u) <= level {
				units = append(units, u)
			}
		}
		e.Units = units
		out = append(out, e)
	}
	return out
}

func unitLevel(u string) int {
	for _, e := range vocabEntries {
		if e.Name == u && (e.Kind == "unit" || e.Kind == "event") {
			return e.Level
		}
	}
	panic("vocab: no unit " + u)
}

// Vocab returns the rule grammar at a client level as a JSON Schema (draft
// 2020-12) for a spec's rules and defs, with each entry's level, units,
// class, fit and bound under "x-glamour", and the caps at the root (§17.3).
// It describes specs as glamour writes them, a Spec marshalled or a
// Program's CanonicalJSON, which leave out fields that are null, zero, false
// or empty: validate json.Marshal of Parse's result, or CanonicalJSON, never
// the bytes as submitted. Annotations use the keywords x-glamour and
// x-glamour-range, which a strict validator such as Ajv must be told of.
// Compile is the final judge: the schema can't express every check, such as
// a tree's growth or where delay may go, but every spec Compile accepts at
// the level is valid under it, written either way.
func Vocab(level int) ([]byte, error) {
	if level < levelRules || level > LevelMax {
		return nil, fmt.Errorf("glamour: vocab: rules are levels %d–%d in this build, not %d", levelRules, LevelMax, level)
	}
	b := &vocabBuilder{level: level, defs: obj{}}
	b.build(false)
	b.build(true)
	rules := []any{ref("rule_" + uDatagram), ref("rule_" + uTimer)}
	if level >= levelInitialRules {
		rules = slices.Insert(rules, 1, any(ref("rule_"+uInitial)))
	}
	if level >= levelDNS {
		rules = append(rules, ref("rule_"+uDNS))
	}
	if level >= levelTLS {
		rules = append(rules, ref("rule_"+uTLS))
	}
	s := obj{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"title":       fmt.Sprintf("glamour rules, glamour_v1.%d", level),
		"description": "A shaping spec's rules and defs, as glamour writes them: absent fields are left out, not null, zero, false or empty, so validate a spec as glamour marshals it (or its canonical JSON), not as submitted. Other sections are checked by Compile. x-glamour and x-glamour-range are annotations.",
		"type":        "object",
		"required":    []string{"shaping", "rules"},
		"properties": obj{
			"shaping": obj{"const": 1},
			"name":    obj{"type": "string"},
			"key": obj{"type": "object", "required": []string{"kdf"}, "additionalProperties": false,
				"description": "the key a template's tag field needs",
				"properties":  obj{"kdf": obj{"enum": []string{"raw", "sha256-prefix", "hkdf-sha256"}}, "info": obj{"type": "string"}}},
			"rules": obj{"type": "array", "minItems": 1, "maxItems": capRules, "items": obj{"oneOf": rules}},
			"defs": obj{"type": "object", "maxProperties": capDefs, "propertyNames": nameSchema,
				"additionalProperties": ref("def")},
		},
		"$defs": b.defs,
		"x-glamour": obj{
			"level":   level,
			"entries": VocabEntries(level),
			"caps": obj{
				"rules": capRules, "steps_per_tree": capRuleSteps, "tree_depth": capRuleDepth,
				"outputs_per_unit": capRuleOutputs, "injected_per_tree": capPreludePerTrigger,
				"blocking_ms_per_write": capGapMS, "initial_growth_bytes": capInitialGrowth,
				"pings_per_tree": capInitialPings, "defs": capDefs, "params_per_def": capDefParams,
				"fake_acks_per_tree": 1, "decoys_per_tree": capInitialDecoys,
				"spec_bytes":  capSpecBytes,
				"tls_records": capTLSRecords, "tls_writes": capTLSWrites, "tls_hello_bytes": capTLSHello,
			},
		},
	}
	return json.MarshalIndent(s, "", "  ")
}

type obj = map[string]any

func ref(name string) obj { return obj{"$ref": "#/$defs/" + name} }

// nameSchema is validName: up to 32 of a-z, 0-9 and _.
var nameSchema = obj{"type": "string", "pattern": "^[a-z0-9_]{1,32}$"}

type vocabBuilder struct {
	level int
	defs  obj
	def   bool // building a def's body, where params may stand for distributions
}

func (b *vocabBuilder) has(level int) bool { return b.level >= level }

// entry is an entry's annotation, encoded as the root's list encodes it.
func (b *vocabBuilder) entry(name string) obj {
	for _, e := range VocabEntries(b.level) {
		if e.Name == name {
			e.Doc = ""
			js, _ := json.Marshal(e)
			var o obj
			_ = json.Unmarshal(js, &o)
			delete(o, "doc")
			return o
		}
	}
	panic("vocab: no entry " + name)
}

// suffix names the def-body variant of a $def.
func (b *vocabBuilder) suffix() string {
	if b.def {
		return "_in_def"
	}
	return ""
}

func integer(lo, hi int64) obj { return obj{"type": "integer", "minimum": lo, "maximum": hi} }

// ranged is an integer field's range, annotated so tests probe it.
func ranged(lo, hi int64) obj {
	o := integer(lo, hi)
	o["x-glamour-range"] = []int64{lo, hi}
	return o
}

// dist is a distribution whose every value lies in [lo, hi] (dist.go). In
// a def's body it may also be a param.
func (b *vocabBuilder) dist(lo, hi int64, matchNext bool) obj {
	name := fmt.Sprintf("dist_%d_%d", lo, hi)
	if matchNext {
		name += "_or_match_next"
	}
	name += b.suffix()
	if _, ok := b.defs[name]; !ok {
		b.defs[name] = distForms(integer(lo, hi), matchNext, b.def)
	}
	r := ref(name)
	r["x-glamour-range"] = []int64{lo, hi}
	return r
}

// anyDist is a def's param value: any distribution, whose range is checked
// where the param stands.
func anyDist() obj { return distForms(obj{"type": "integer"}, true, false) }

func distForms(v obj, matchNext, param bool) obj {
	resample := obj{"enum": []string{"per_packet", "per_flow"}}
	forms := []any{
		v,
		obj{"type": "object", "required": []string{"uniform"}, "additionalProperties": false, "properties": obj{
			"uniform":  obj{"type": "array", "prefixItems": []any{v, v}, "items": false, "minItems": 2},
			"resample": resample}},
		obj{"type": "object", "required": []string{"choice"}, "additionalProperties": false, "properties": obj{
			"choice": obj{"type": "array", "minItems": 1, "maxItems": 32, "items": obj{
				"type": "array", "prefixItems": []any{v, integer(1, 1<<20)}, "items": false, "minItems": 2}},
			"resample": resample}},
		obj{"type": "object", "required": []string{"normal"}, "additionalProperties": false, "properties": obj{
			"normal": obj{"type": "object", "required": []string{"mean", "sd", "min", "max"}, "additionalProperties": false,
				"properties": obj{"mean": obj{"type": "number"}, "sd": obj{"type": "number", "minimum": 0}, "min": v, "max": v}},
			"resample": resample}},
	}
	if matchNext {
		forms = append(forms, obj{"const": "match_next"})
	}
	if param {
		forms = append(forms, ref("param"))
	}
	return obj{"oneOf": forms}
}

func props(required []string, p obj) obj {
	o := obj{"type": "object", "additionalProperties": false, "properties": p}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

// action is a step holding one action: an object with that action's key.
func (b *vocabBuilder) action(name string, inner obj, extra obj) obj {
	p := obj{name: inner}
	for k, v := range extra {
		p[k] = v
	}
	o := props([]string{name}, p)
	o["x-glamour"] = b.entry(name)
	return o
}

func (b *vocabBuilder) steps(list string) obj {
	return obj{"type": "array", "maxItems": capRuleSteps, "items": ref("step_" + list + b.suffix())}
}

func (b *vocabBuilder) build(def bool) {
	b.def = def
	sfx := b.suffix()
	d := b.defs
	if !def {
		d["param"] = props([]string{"param"}, obj{"param": nameSchema})
		d["def"] = props([]string{"do"}, obj{
			"params": obj{"type": "object", "maxProperties": capDefParams, "propertyNames": nameSchema, "additionalProperties": ref("dist")},
			"do":     obj{"type": "array", "minItems": 1, "maxItems": capRuleSteps, "items": ref("step_any_in_def")},
		})
		d["use"] = props([]string{"use"}, obj{
			"use":  nameSchema,
			"with": obj{"type": "object", "maxProperties": capDefParams, "propertyNames": nameSchema, "additionalProperties": ref("dist")},
		})
		d["dist"] = anyDist()
		d["span"] = obj{"oneOf": []any{integer(1, maxEveryPackets),
			obj{"type": "array", "prefixItems": []any{integer(1, maxEveryPackets), integer(1, maxEveryPackets)}, "items": false, "minItems": 2}},
			"x-glamour-range": []int64{1, maxEveryPackets}}
		b.content()
		b.triggers()
	}

	inject := props([]string{"content"}, obj{
		"at":            obj{"enum": []string{"before", "after"}},
		"count":         b.dist(0, capPreludePerTrigger, false),
		"gap_ms":        b.dist(0, capGapMS, false),
		"size":          b.dist(1, capWire, true),
		"size_fallback": ranged(1, capWire),
		"content":       ref("content"),
		"set": obj{"type": "array", "items": obj{"type": "object", "required": []string{"byte"}, "additionalProperties": false,
			"anyOf":      []any{obj{"required": []string{"or"}}, obj{"required": []string{"and"}}, obj{"required": []string{"xor"}}},
			"properties": obj{"byte": ranged(0, capWire-1), "or": ranged(0, 255), "and": ranged(0, 255), "xor": ranged(0, 255)}}},
	})
	// What a content kind does with size, as compileInjection checks it.
	has := func(kinds ...string) obj {
		var any []any
		for _, k := range kinds {
			any = append(any, obj{"required": []string{k}})
		}
		return obj{"required": []string{"content"}, "properties": obj{"content": obj{"anyOf": any}}}
	}
	matchNext := obj{"const": "match_next"}
	if def {
		matchNext = obj{"anyOf": []any{matchNext, ref("param")}}
	}
	inject["allOf"] = []any{
		obj{"if": has("random", "quic_invalid_initial"), "then": obj{"required": []string{"size"}}},
		obj{"if": has("dns_query", "stun_binding_request", "utp_syn"), "then": obj{"not": obj{"required": []string{"size"}}}},
		obj{"if": obj{"required": []string{"size_fallback"}}, "then": obj{"required": []string{"size"}, "properties": obj{"size": matchNext}}},
	}
	d["inject"+sfx] = b.action("inject", inject, nil)
	empty := obj{"type": "object", "maxProperties": 0}
	d["duplicate"+sfx] = b.action("duplicate", empty, obj{
		"branches": obj{"type": "array", "maxItems": 2, "items": obj{"oneOf": []any{b.steps(uDatagram), obj{"type": "null"}}}}})
	d["drop"+sfx] = b.action("drop", empty, nil)
	d["delay"+sfx] = b.action("delay", props([]string{"ms"}, obj{"ms": b.dist(0, capGapMS, false)}), nil)
	lists := []string{uDatagram, uTimer}
	if b.has(levelInitialRules) {
		lists = append(lists, uInitial)
	}
	if b.has(levelDNS) {
		lists = append(lists, uDNS)
	}
	if b.has(levelTLS) {
		lists = append(lists, uTLS)
	}
	if def {
		lists = append(lists, "any")
	}
	for _, l := range lists {
		d["choose_"+l+sfx] = b.action("choose", obj{"type": "array", "minItems": 2, "maxItems": capRuleOutputs,
			"items": props([]string{"weight", "do"}, obj{"weight": ranged(1, 1000), "do": b.steps(l)})}, nil)
	}
	if b.has(levelInitialRules) {
		d["split"+sfx] = b.action("split", props([]string{"field", "pieces"}, obj{
			"field":  obj{"const": "crypto"},
			"pieces": b.dist(1, maxRulePieces, false),
			"at":     obj{"type": "array", "maxItems": 1, "items": obj{"const": "tls.sni.middle", "x-glamour": b.entry("tls.sni.middle")}},
		}), nil)
		d["reorder"+sfx] = b.action("reorder", props([]string{"field", "order"}, obj{
			"field": obj{"enum": []string{"crypto", "frames"}},
			"order": obj{"enum": []string{"keep", "reverse", "shuffle"}},
		}), nil)
		at := obj{"enum": []string{"random", "start", "end"}}
		if b.has(levelEngineRules) {
			at = obj{"enum": []string{"random", "start", "end", "before_crypto", "after_crypto"}}
		}
		frame := func(name string, required []string, p obj) obj {
			p["frame"] = obj{"const": name}
			p["at"] = at
			o := props(append([]string{"frame"}, required...), p)
			o["x-glamour"] = b.entry(name)
			return o
		}
		forms := []any{frame("ping", nil, obj{"count": b.dist(0, capInitialPings, false)})}
		if b.has(levelEngineRules) {
			forms = append(forms,
				frame("ack", []string{"largest"}, obj{
					"largest": b.dist(fakeACKMin, 1<<30-1, false),
					"ranges":  b.dist(0, 4, false),
				}),
				// A decoy's content is size and fill, or client_hello.
				func() obj {
					o := frame("crypto", []string{"offset"}, obj{
						"offset":       b.dist(decoyFloor(b.level), maxCryptoOffset-1, false),
						"size":         b.dist(1, capDecoySize, false),
						"fill":         obj{"enum": []string{"random", "zero"}},
						"client_hello": props([]string{"sni"}, obj{"sni": obj{"type": "string"}}),
					})
					o["oneOf"] = []any{
						obj{"required": []string{"size"}, "not": obj{"required": []string{"client_hello"}}},
						obj{"required": []string{"client_hello"}, "not": obj{"anyOf": []any{obj{"required": []string{"size"}}, obj{"required": []string{"fill"}}}}},
					}
					return o
				}())
		}
		d["insert"+sfx] = b.action("insert", obj{"oneOf": forms}, nil)
		if b.has(levelEngineRules) {
			d["tamper"+sfx] = b.action("tamper", props([]string{"field", "value"}, obj{
				"field": obj{"const": "header.reserved_bits", "x-glamour": b.entry("header.reserved_bits")},
				"op":    obj{"enum": []string{"set", "or", "xor"}},
				"value": b.dist(1, 3, false),
			}), nil)
		}
		pad := props(nil, obj{"lead": b.dist(0, capInitialPad, false), "between": b.dist(0, capInitialPad, false)})
		pad["minProperties"] = 1
		d["pad"+sfx] = b.action("pad", pad, nil)
		d["encode"+sfx] = b.action("encode", props([]string{"field", "width"}, obj{
			"field": obj{"enum": []string{"crypto.offset", "crypto.length"}},
			"width": b.dist(1, 8, false),
		}), nil)
	}

	if b.has(levelDNS) {
		question := props([]string{"record"}, obj{
			"record": obj{"const": "question", "x-glamour": b.entry("question")},
			"copy":   obj{"enum": []string{"pointer", "labels"}},
			"name":   obj{"type": "string"},
			"count":  b.dist(1, capDNSQuestions, false),
			"type":   b.dist(0, 65535, false),
			"class":  b.dist(0, 65535, false),
		})
		question["oneOf"] = []any{obj{"required": []string{"copy"}}, obj{"required": []string{"name"}}}
		opt := props([]string{"record"}, obj{
			"record":   obj{"const": "opt", "x-glamour": b.entry("opt")},
			"udp_size": b.dist(0, 65535, false),
			"version":  b.dist(0, 255, false),
			"do":       obj{"type": "boolean"},
			"options": obj{"type": "array", "maxItems": capDNSOptions,
				"items": props([]string{"code"}, obj{"code": b.dist(0, 65535, false), "size": b.dist(0, capDNSOptSize, false)})},
		})
		d["insert_dns"+sfx] = b.action("insert", obj{"oneOf": []any{question, opt}}, nil)
		enc := props([]string{"field"}, obj{
			"field": obj{"const": "question.name", "x-glamour": b.entry("question.name")},
			"case":  obj{"const": "random"},
			"chain": b.dist(1, capDNSChain, false),
			"via":   obj{"const": "answer"},
		})
		enc["oneOf"] = []any{
			obj{"required": []string{"case"}, "not": obj{"anyOf": []any{obj{"required": []string{"chain"}}, obj{"required": []string{"via"}}}}},
			obj{"required": []string{"chain"}, "not": obj{"required": []string{"case"}}},
		}
		d["encode_dns"+sfx] = b.action("encode", enc, nil)
		d["tamper_dns"+sfx] = b.action("tamper", props([]string{"field", "value"}, obj{
			"field": obj{"enum": []string{"header.flags", "header.qdcount", "header.ancount", "header.nscount", "header.arcount"}, "x-glamour": b.entry("header.dns")},
			"op":    obj{"enum": []string{"set", "or", "xor"}},
			"value": b.dist(0, 65535, false),
		}), nil)
		d["pad_dns"+sfx] = b.action("pad", props([]string{"trail"}, obj{"trail": b.dist(1, capDNSTrail, false)}), nil)
	}

	if b.has(levelTLS) {
		pos := obj{"enum": slices.Clone(tlsPosNames)}
		at := obj{"type": "array", "maxItems": len(tlsPosNames), "uniqueItems": true, "items": pos}
		d["split_tls"+sfx] = b.action("split", props([]string{"field", "pieces"}, obj{
			"field":  obj{"const": "records"},
			"pieces": b.dist(2, capTLSRecords, false),
			"at":     at,
		}), nil)
		d["segment"+sfx] = b.action("segment", props([]string{"pieces"}, obj{
			"pieces":   b.dist(2, capTLSWrites, false),
			"at":       at,
			"delay_ms": b.dist(0, capGapMS, false),
		}), nil)
	}

	stepsOf := map[string][]string{
		uDatagram: {"inject", "duplicate", "drop", "delay", "choose_" + uDatagram},
		uTimer:    {"inject", "choose_" + uTimer},
		uInitial:  {"split", "reorder", "insert", "pad", "encode", "choose_" + uInitial},
	}
	if b.has(levelEngineRules) {
		stepsOf[uInitial] = append(stepsOf[uInitial], "tamper")
	}
	dnsSteps := []string{"insert_dns", "encode_dns", "tamper_dns", "pad_dns"}
	if b.has(levelDNS) {
		stepsOf[uDNS] = append(slices.Clone(dnsSteps), "choose_"+uDNS)
	}
	tlsSteps := []string{"split_tls", "segment"}
	if b.has(levelTLS) {
		stepsOf[uTLS] = append(slices.Clone(tlsSteps), "choose_"+uTLS)
	}
	if def {
		// A def's body has no unit of its own: it takes every action, and
		// Compile checks each against the unit of the rule that uses it.
		all := []string{"inject", "duplicate", "drop", "delay", "choose_any"}
		if b.has(levelInitialRules) {
			all = append(all, "split", "reorder", "insert", "pad", "encode")
		}
		if b.has(levelEngineRules) {
			all = append(all, "tamper")
		}
		if b.has(levelDNS) {
			all = append(all, dnsSteps...)
		}
		if b.has(levelTLS) {
			all = append(all, tlsSteps...)
		}
		stepsOf["any"] = all
	}
	for _, l := range lists {
		var one []any
		for _, a := range stepsOf[l] {
			one = append(one, ref(a+sfx))
		}
		if !def {
			one = append(one, ref("use"))
		}
		d["step_"+l+sfx] = obj{"oneOf": one}
	}
}

// templateFieldSchema is an inject template's field: one branch per kind
// the field-kind registry lets a template use, each with that kind's own
// keys (fields.go).
func templateFieldSchema(level int) obj {
	tail := level >= levelFormatTail
	param := map[fieldParam]func(d *fieldKindDef) obj{
		pValue: func(*fieldKindDef) obj { return obj{"type": "integer", "minimum": 0} },
		pUnit:  func(*fieldKindDef) obj { return obj{"enum": []string{"us", "ms", "s"}} },
		pEpoch: func(*fieldKindDef) obj { return obj{"enum": []string{"engine_start", "unix"}} },
		pOf: func(d *fieldKindDef) obj {
			var of []string
			for _, o := range d.templateOf {
				if templateOfLevel[o] <= level {
					of = append(of, o)
				}
			}
			if len(of) == 1 {
				return obj{"const": of[0]}
			}
			return obj{"enum": of}
		},
		pAdjust: func(*fieldKindDef) obj { return obj{"type": "integer"} },
		pMask:   func(*fieldKindDef) obj { return obj{"type": "integer", "minimum": 1} },
		pVarint: func(*fieldKindDef) obj { return obj{"type": "boolean"} },
		pHex:    func(*fieldKindDef) obj { return hexString(maxTemplateRun) },
		pOptions: func(*fieldKindDef) obj {
			return obj{"type": "array", "minItems": 1, "maxItems": maxChoiceOptions, "items": hexString(maxTemplateRun)}
		},
	}
	var kinds []any
	for i := range fieldKindDefs {
		d := &fieldKindDefs[i]
		if !d.template || d.level > level {
			continue
		}
		p := obj{
			"name": obj{"type": "string"},
			"kind": obj{"const": d.name},
		}
		if d.kind != fHex && d.kind != fChoice {
			p["bytes"] = ranged(1, 8)
			p["bits"] = ranged(1, 64)
			p["le"] = obj{"type": "boolean"}
		}
		if tail && d.runBytes > 0 {
			p["bytes"] = ranged(1, int64(d.runBytes))
		}
		if d.wholeBytes {
			// bits may name the same widths, in bits.
			p["bytes"] = ranged(int64(d.minBytes), 8)
			var bits []int
			for n := d.minBytes; n <= 8; n++ {
				bits = append(bits, 8*n)
			}
			p["bits"] = obj{"enum": bits}
		}
		req := []string{"kind"}
		keys := d.params
		if tail {
			keys = append(slices.Clone(keys), d.tplParams...)
		}
		for _, k := range keys {
			p[fieldParamNames[k]] = param[k](d)
		}
		for _, k := range d.required {
			req = append(req, fieldParamNames[k])
		}
		br := props(req, p)
		br["description"] = d.doc
		switch {
		case !tail && d.preTailDoc != "":
			br["description"] = d.preTailDoc
		case d.templateDoc != "":
			br["description"] = d.templateDoc
		}
		kinds = append(kinds, br)
	}
	return obj{"oneOf": kinds}
}

// hexString is a byte string written in hex, of 1 to n bytes.
func hexString(n int) obj {
	return obj{"type": "string", "pattern": fmt.Sprintf("^(0x)?([0-9a-fA-F]{2}){1,%d}$", n)}
}

func (b *vocabBuilder) content() {
	field := templateFieldSchema(b.level)
	empty := obj{"type": "object", "maxProperties": 0}
	kinds := obj{
		"random":   empty,
		"hex":      obj{"type": "string", "pattern": "^(0x)?([0-9a-fA-F]{2})+$"},
		"template": obj{"type": "array", "minItems": 1, "items": field},
		"quic_invalid_initial": props([]string{"version"}, obj{
			"version":  obj{"oneOf": []any{obj{"enum": []string{"reserved_random", "draft_random"}}, obj{"type": "string", "pattern": "^0x[0-9a-fA-F]+$"}}},
			"dcid_len": ranged(0, 20),
			"scid_len": ranged(0, 20),
		}),
		"dns_query": props([]string{"names"}, obj{
			"names": obj{"type": "array", "minItems": 1, "maxItems": 16, "items": obj{"type": "string"}},
			"qtype": obj{"oneOf": []any{obj{"type": "string"}, ranged(1, 65535)}},
		}),
		"stun_binding_request": empty,
		"utp_syn":              empty,
	}
	var one []any
	for _, e := range vocabEntries {
		if e.Kind != "content" {
			continue
		}
		o := props([]string{e.Name}, obj{e.Name: kinds[e.Name]})
		o["x-glamour"] = b.entry(e.Name)
		one = append(one, o)
	}
	b.defs["content"] = obj{"oneOf": one}
}

func (b *vocabBuilder) triggers() {
	pred := func(name string, s obj) obj {
		s["x-glamour"] = b.entry(name)
		return s
	}
	p := pred("p", b.dist(0, 100, false))
	out := obj{"const": "out"}
	b.defs["on_"+uDatagram] = props([]string{"unit", "dir"}, obj{
		"unit": obj{"const": uDatagram, "x-glamour": b.entry(uDatagram)},
		"dir":  out,
		"where": props(nil, obj{
			"flow_start":    pred("flow_start", obj{"type": "boolean"}),
			"client_hello":  pred("client_hello", obj{"type": "boolean"}),
			"every_packets": pred("every_packets", b.dist(1, maxEveryPackets, false)),
			"after_idle_ms": pred("after_idle_ms", b.dist(1, maxTriggerMS, false)),
			"nth":           pred("nth", ref("span")),
		}),
		"p": p,
	})
	b.defs["on_"+uTimer] = props([]string{"periodic_ms", "while_active_ms"}, obj{
		"periodic_ms":     pred(uTimer, b.dist(capMinPeriodicMS, maxTriggerMS, false)),
		"while_active_ms": ranged(1, capWhileActiveMS),
		"p":               p,
	})
	if b.has(levelInitialRules) {
		b.defs["on_"+uInitial] = props([]string{"unit", "dir"}, obj{
			"unit": obj{"const": uInitial, "x-glamour": b.entry(uInitial)},
			"dir":  out,
			"where": props(nil, obj{
				"carries": pred("carries", obj{"const": "client_hello"}),
				"nth":     pred("nth", ref("span")),
			}),
			"p": p,
		})
	}
	if b.has(levelDNS) {
		b.defs["on_"+uDNS] = props([]string{"unit", "dir"}, obj{
			"unit": obj{"const": uDNS, "x-glamour": b.entry(uDNS)},
			"dir":  out,
			"p":    p,
		})
	}
	if b.has(levelTLS) {
		b.defs["on_"+uTLS] = props([]string{"unit", "dir"}, obj{
			"unit": obj{"const": uTLS, "x-glamour": b.entry(uTLS)},
			"dir":  out,
			"p":    p,
		})
	}
	units := []string{uDatagram, uTimer}
	if b.has(levelInitialRules) {
		units = append(units, uInitial)
	}
	if b.has(levelDNS) {
		units = append(units, uDNS)
	}
	if b.has(levelTLS) {
		units = append(units, uTLS)
	}
	for _, u := range units {
		b.defs["rule_"+u] = props([]string{"on", "do"}, obj{"on": ref("on_" + u), "do": obj{
			"type": "array", "maxItems": capRuleSteps, "items": ref("step_" + u)}})
	}
}
