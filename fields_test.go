package glamour

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A value for each kind-specific key that compiles where the key applies.
var fieldParamValues = map[fieldParam]string{
	pValue: `"value":1`, pStart: `"start":"zero"`, pStep: `"step":1`, pAdvance: `"advance":"on_send"`,
	pUnit: `"unit":"ms"`, pEpoch: `"epoch":"unix"`, pOf: `"of":"datagram"`, pAdjust: `"adjust":1`,
	pMask: `"mask":1`, pVarint: `"varint":true`, pHex: `"hex":"0x01"`, pOptions: `"options":["0x01"]`,
}

// fieldWidth is a width each kind compiles with: hex and choice take none.
func fieldWidth(d *fieldKindDef) string {
	if d.kind == fHex || d.kind == fChoice {
		return ""
	}
	return `"bytes":8,`
}

// The registry's keys are FieldSpec's: the ones every field has, and one
// fieldParam for each of the rest, which set reports alone.
func TestFieldRegistryMatchesSpec(t *testing.T) {
	var params []string
	for p, name := range fieldParamNames {
		params = append(params, name)
		var f FieldSpec
		if err := json.Unmarshal([]byte("{"+fieldParamValues[fieldParam(p)]+"}"), &f); err != nil {
			t.Fatal(err)
		}
		for q := range fieldParamNames {
			if f.set(fieldParam(q)) != (q == p) {
				t.Fatalf("with only %s set, set(%s) = %v", name, fieldParamNames[q], f.set(fieldParam(q)))
			}
		}
	}
	sameSet(t, "field keys", append(params, "name", "bytes", "bits", "le", "kind"), jsonFields(FieldSpec{}))
	if len(fieldKinds) != len(fieldKindDefs) || len(fieldKindNames) != len(fieldKindDefs) {
		t.Fatal("two field kinds share a name or an ID")
	}
	for _, d := range fieldKindDefs {
		for _, r := range d.required {
			if !d.takes(r) {
				t.Fatalf("%s requires %s, which it doesn't take", d.name, fieldParamNames[r])
			}
		}
		if d.wireOnly && d.fragOnly {
			t.Fatalf("%s can't be both wire-only and fragment-only", d.name)
		}
	}
}

// Every kind refuses every key it doesn't take, with the error that names
// the key's group, in a template and in a header; a key it takes only in a
// template, a header refuses as such.
func TestFieldKindsRefuseOtherKeys(t *testing.T) {
	for _, d := range fieldKindDefs {
		for p := range fieldParamNames {
			fp := fieldParam(p)
			for _, tpl := range []bool{true, false} {
				if d.takesIn(fp, tpl) || !tpl && d.templateOnly {
					continue
				}
				js := fmt.Sprintf(`[{"name":"f",%s"kind":%q,%s}]`, fieldWidth(&d), d.name, fieldParamValues[fp])
				var fs []FieldSpec
				if err := json.Unmarshal([]byte(js), &fs); err != nil {
					t.Fatal(err)
				}
				var n int
				_, err := compileFields(fs, map[string]bool{}, &n, tpl)
				want := fieldParamGroups[p] + " does not apply to kind " + d.name
				if !tpl && d.takesIn(fp, true) {
					want = fieldParamGroups[p] + " applies to kind " + d.name + " only in an inject template"
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s with %s (template %v): got %v, want %q", d.name, fieldParamNames[p], tpl, err, want)
				}
			}
		}
	}
}

// A header refuses the template-only kinds.
func TestHeaderRefusesTemplateKinds(t *testing.T) {
	for _, d := range fieldKindDefs {
		js := fmt.Sprintf(`[{"name":"f",%s"kind":%q}]`, fieldWidth(&d), d.name)
		var fs []FieldSpec
		if err := json.Unmarshal([]byte(js), &fs); err != nil {
			t.Fatal(err)
		}
		var n int
		_, err := compileFields(fs, map[string]bool{}, &n, false)
		only := err != nil && strings.Contains(err.Error(), "is only for inject templates")
		if only != d.templateOnly {
			t.Errorf("%s in a header: got %v", d.name, err)
		}
	}
}

// A template takes exactly the kinds the registry marks, and a length
// field only of what templateOf lists.
func TestTemplateFieldKinds(t *testing.T) {
	for _, d := range fieldKindDefs {
		var keys []string
		for _, r := range d.required {
			keys = append(keys, fieldParamValues[r])
		}
		extra := ""
		if len(keys) > 0 {
			extra = "," + strings.Join(keys, ",")
		}
		spec := fmt.Sprintf(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"t"},"prelude":[{"when":"flow_start","size":40,"content":{"template":[{"name":"f",%s"kind":%q%s}]}}]}`, fieldWidth(&d), d.name, extra)
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if d.template && err != nil {
			t.Errorf("%s: a template refused it: %v", d.name, err)
		}
		if !d.template && (err == nil || !strings.Contains(err.Error(), "not available in templates")) {
			t.Errorf("%s: got %v, want it refused in templates", d.name, err)
		}
	}
	// Pinned here: a template has no payload or padding to measure.
	if got := fieldKindByID[fLength].templateOf; !slices.Equal(got, []string{"datagram", "rest"}) {
		t.Fatalf("a template's length may be of %v, want datagram or rest", got)
	}
	for _, of := range []string{"payload", "padding"} {
		spec := `{"shaping":1,"prelude":[{"when":"flow_start","size":40,"content":{"template":[{"name":"l","bytes":2,"kind":"length","of":"` + of + `"}]}}]}`
		if _, err := CompileJSON([]byte(spec), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "a length field must be of datagram or rest") {
			t.Errorf("length of %s: got %v", of, err)
		}
	}
}

// A wire-only kind is refused in an inner header, and a fragment-only one
// outside a fragment stage's header, from the registry's flags.
func TestFieldKindPlacement(t *testing.T) {
	const wireErr, fragErr = "fields belong to the outermost header", "belongs in a fragment header"
	const outer = `{"header":[{"name":"m","bytes":1,"kind":"const","value":7}]}`
	for _, d := range fieldKindDefs {
		var keys []string
		for _, r := range d.required {
			if r == pOf {
				keys = append(keys, `"of":"x"`)
				continue
			}
			keys = append(keys, fieldParamValues[r])
		}
		extra := ""
		if len(keys) > 0 {
			extra = "," + strings.Join(keys, ",")
		}
		field := fmt.Sprintf(`{"name":"f","bytes":8,"kind":%q%s}`, d.name, extra)
		// Pinned here, not read from the flags, so a flag dropped from the
		// registry fails.
		want, ok := map[string]string{
			"message": wireErr, "conn_id": wireErr, "echo": wireErr, "echo_delta": wireErr, "tag": wireErr,
			"fragment_index": fragErr, "fragment_count": fragErr,
		}[d.name]
		if ok != (d.wireOnly || d.fragOnly) {
			t.Errorf("%s: placement flags wireOnly=%v fragOnly=%v, but the test expects it restricted=%v", d.name, d.wireOnly, d.fragOnly, ok)
		}
		if !ok {
			continue
		}
		// An inner header, under a const outer one; for echo, x is its target.
		inner := `{"header":[{"name":"x","bytes":8,"kind":"timestamp","unit":"ms"},` + field + `]}`
		spec := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"t"},"framing":{"stages":[` + inner + `,` + outer + `]}}`
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s in an inner header: got %v, want %q", d.name, err, want)
		}
	}
}
