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
// the key's group.
func TestFieldKindsRefuseOtherKeys(t *testing.T) {
	for _, d := range fieldKindDefs {
		for p := range fieldParamNames {
			if d.takes(fieldParam(p)) {
				continue
			}
			js := fmt.Sprintf(`[{"name":"f","bytes":8,"kind":%q,%s}]`, d.name, fieldParamValues[fieldParam(p)])
			var fs []FieldSpec
			if err := json.Unmarshal([]byte(js), &fs); err != nil {
				t.Fatal(err)
			}
			var n int
			_, err := compileFields(fs, map[string]bool{}, &n)
			want := fieldParamGroups[p] + " does not apply to kind " + d.name
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s with %s: got %v, want %q", d.name, fieldParamNames[p], err, want)
			}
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
		spec := fmt.Sprintf(`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"t"},"prelude":[{"when":"flow_start","size":40,"content":{"template":[{"name":"f","bytes":8,"kind":%q%s}]}}]}`, d.name, extra)
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if d.template && err != nil {
			t.Errorf("%s: a template refused it: %v", d.name, err)
		}
		if !d.template && (err == nil || !strings.Contains(err.Error(), "not available in templates")) {
			t.Errorf("%s: got %v, want it refused in templates", d.name, err)
		}
	}
	for _, of := range []string{"payload", "padding"} {
		if slices.Contains(fieldKindByID[fLength].templateOf, of) {
			continue
		}
		spec := `{"shaping":1,"prelude":[{"when":"flow_start","size":40,"content":{"template":[{"name":"l","bytes":2,"kind":"length","of":"` + of + `"}]}}]}`
		if _, err := CompileJSON([]byte(spec), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "a length field must be of datagram") {
			t.Errorf("length of %s: got %v", of, err)
		}
	}
}
