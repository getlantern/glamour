package glamour

import "strings"

// The field-kind registry: every kind a header field (§3.2) or an inject
// template's field can have, with where it may sit and which parameters it
// takes. compileFields, the template check and the vocab's template schema
// all read it, so a kind is declared once (§17.3's one format language).

// fieldParam is one of FieldSpec's kind-specific keys. Their order is the
// order compileFields reports a misplaced one in.
type fieldParam uint8

const (
	pValue fieldParam = iota
	pStart
	pStep
	pAdvance
	pUnit
	pEpoch
	pOf
	pAdjust
)

// fieldParamNames are the JSON keys, and fieldParamGroups the names an
// error gives a misplaced one: a counter's three keys are one group.
var (
	fieldParamNames  = [...]string{pValue: "value", pStart: "start", pStep: "step", pAdvance: "advance", pUnit: "unit", pEpoch: "epoch", pOf: "of", pAdjust: "adjust"}
	fieldParamGroups = [...]string{pValue: "value", pStart: "start/step/advance", pStep: "start/step/advance", pAdvance: "start/step/advance", pUnit: "unit/epoch", pEpoch: "unit/epoch", pOf: "of", pAdjust: "adjust"}
)

// set reports which of FieldSpec's kind-specific keys f sets.
func (f *FieldSpec) set(p fieldParam) bool {
	switch p {
	case pValue:
		return f.Value != nil
	case pStart:
		return f.Start != nil
	case pStep:
		return f.Step != nil
	case pAdvance:
		return f.Advance != ""
	case pUnit:
		return f.Unit != ""
	case pEpoch:
		return f.Epoch != ""
	case pOf:
		return f.Of != ""
	case pAdjust:
		return f.Adjust != 0
	}
	return false
}

// fieldKindDef declares one field kind.
type fieldKindDef struct {
	name string
	kind uint8
	// params are the kind-specific keys it takes, and required those of
	// them it needs.
	params, required []fieldParam
	// wireOnly kinds sit only in the outermost header, fragOnly ones only
	// in a fragment stage's header.
	wireOnly, fragOnly bool
	// template is whether an inject template may use it, and templateOf,
	// when set, the only values of of a template's field may take.
	template   bool
	templateOf []string
	// wholeBytes kinds are byte fields of minBytes to 8 bytes.
	wholeBytes bool
	minBytes   int
	doc        string
	// templateDoc, when set, is what the kind means in an inject template,
	// which nothing parses, for the vocab.
	templateDoc string
}

var fieldKindDefs = []fieldKindDef{
	{name: "const", kind: fConst, params: []fieldParam{pValue}, required: []fieldParam{pValue}, template: true,
		doc: "value; a parse drops a datagram where it differs", templateDoc: "value"},
	{name: "message", kind: fMessage, wireOnly: true,
		doc: "the message type being sent; a parse dispatches on it"},
	{name: "random", kind: fRandom, template: true,
		doc: "drawn from the flow's PRNG; a parse ignores it"},
	{name: "counter", kind: fCounter, params: []fieldParam{pStart, pStep, pAdvance},
		doc: "per-peer counter from start (zero, random or a number), adding step on_send or per_message"},
	{name: "timestamp", kind: fTimestamp, params: []fieldParam{pUnit, pEpoch}, required: []fieldParam{pUnit}, template: true,
		doc: "the clock in unit (us, ms or s) since epoch (engine_start or unix), truncated to the width"},
	{name: "echo", kind: fEcho, params: []fieldParam{pOf}, required: []fieldParam{pOf}, wireOnly: true,
		doc: "the last value of field of received from this peer"},
	{name: "echo_delta", kind: fEchoDelta, params: []fieldParam{pOf}, required: []fieldParam{pOf}, wireOnly: true,
		doc: "now minus the last value of timestamp field of received from this peer"},
	{name: "conn_id", kind: fConnID, wireOnly: true,
		doc: "the per-peer connection ID, by the stage's conn_id rules"},
	{name: "length", kind: fLength, params: []fieldParam{pOf, pAdjust}, required: []fieldParam{pOf}, template: true, templateOf: []string{"datagram"},
		doc: "the length of of (payload, padding or datagram) plus adjust; a parse checks it", templateDoc: "the datagram's length plus adjust"},
	{name: "fragment_index", kind: fFragIndex, fragOnly: true,
		doc: "this fragment's index, set by the fragment stage"},
	{name: "fragment_count", kind: fFragCount, fragOnly: true,
		doc: "the message's fragment count, set by the fragment stage"},
	{name: "tag", kind: fTag, wireOnly: true, template: true, wholeBytes: true, minBytes: 4,
		doc: "a keyed SipHash over the rest of the datagram, 4–8 whole bytes; a parse checks it before any state", templateDoc: "a keyed SipHash over the rest of the datagram, 4–8 whole bytes, which lets the server tell the datagram from framed data"},
}

// The lookups are variables, not filled by init, so that package-level
// variables using them, such as builtinLayouts, see them filled.
var (
	fieldKinds = func() map[string]uint8 {
		m := map[string]uint8{}
		for _, d := range fieldKindDefs {
			m[d.name] = d.kind
		}
		return m
	}()
	fieldKindNames = func() map[uint8]string {
		m := map[uint8]string{}
		for _, d := range fieldKindDefs {
			m[d.kind] = d.name
		}
		return m
	}()
	fieldKindByID = func() map[uint8]*fieldKindDef {
		m := map[uint8]*fieldKindDef{}
		for i := range fieldKindDefs {
			m[fieldKindDefs[i].kind] = &fieldKindDefs[i]
		}
		return m
	}()
)

// templateKinds lists, for the vocab's docs, the kinds a template takes.
func templateKinds() string {
	var out []string
	for _, d := range fieldKindDefs {
		switch {
		case !d.template:
		case d.templateOf != nil:
			out = append(out, d.name+" (of "+strings.Join(d.templateOf, " or ")+")")
		default:
			out = append(out, d.name)
		}
	}
	return strings.Join(out, ", ")
}

// takes reports whether the kind takes key p.
func (d *fieldKindDef) takes(p fieldParam) bool {
	for _, q := range d.params {
		if q == p {
			return true
		}
	}
	return false
}
