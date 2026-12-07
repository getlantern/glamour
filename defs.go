package glamour

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
)

// Def caps (§5).
const (
	capDefs      = 16
	capDefParams = 8
)

// validName is the rule Parse applies to every key, plus a length cap, so
// a spec built in Go meets the same rule as one parsed from JSON.
func validName(s string) bool { return len(s) <= 32 && snakeCase(s) }

// expandDefs returns s with each use step replaced by its def's steps, params
// substituted, and no defs: the spec Compile hashes and compiles (§17.3). s is
// left as it was. The notes name defs no rule uses.
func expandDefs(s *Spec) (*Spec, []string, error) {
	if err := checkDefs(s.Defs); err != nil {
		return nil, nil, err
	}
	e := expander{defs: s.Defs, used: map[string]bool{}}
	out := *s
	out.Defs = nil
	if s.Rules != nil {
		out.Rules = make([]RuleSpec, len(s.Rules))
		for i := range s.Rules {
			n := 0
			do, err := e.list(s.Rules[i].Do, fmt.Sprintf("rules[%d].do", i), &n)
			if err != nil {
				return nil, nil, err
			}
			out.Rules[i] = RuleSpec{On: s.Rules[i].On, Do: do}
		}
	}
	// Every param left is outside a def, wherever a distribution goes.
	if err := strayParams(&out); err != nil {
		return nil, nil, err
	}
	var notes []string
	for _, name := range sortedKeys(s.Defs) {
		if !e.used[name] {
			notes = append(notes, fmt.Sprintf("defs.%s is never used", name))
		}
	}
	return &out, notes, nil
}

func checkDefs(defs map[string]DefSpec) error {
	if len(defs) > capDefs {
		return fmt.Errorf("defs: %d defs, over the cap of %d", len(defs), capDefs)
	}
	for _, name := range sortedKeys(defs) {
		at := "defs." + name
		if !validName(name) {
			return fmt.Errorf("%s: a name is up to 32 of a-z, 0-9 and _", at)
		}
		d := defs[name]
		if len(d.Params) > capDefParams {
			return fmt.Errorf("%s.params: %d params, over the cap of %d", at, len(d.Params), capDefParams)
		}
		for _, k := range sortedKeys(d.Params) {
			if !validName(k) {
				return fmt.Errorf("%s.params.%s: a name is up to 32 of a-z, 0-9 and _", at, k)
			}
			if d.Params[k].Param != "" {
				return fmt.Errorf("%s.params.%s: a default is a distribution, not a param", at, k)
			}
		}
		if len(d.Do) == 0 {
			return fmt.Errorf("%s.do: a def needs at least one step", at)
		}
		if err := noUse(d.Do, at+".do"); err != nil {
			return err
		}
		if n := countSteps(d.Do); n > capRuleSteps {
			return fmt.Errorf("%s.do: %d steps, over the cap of %d", at, n, capRuleSteps)
		}
		refs := map[string]bool{}
		if _, err := mapParams(d.Do, func(p string) (any, error) {
			if _, ok := d.Params[p]; !ok {
				return nil, fmt.Errorf("%s.do: param %q isn't declared in params", at, p)
			}
			refs[p] = true
			return nil, nil
		}); err != nil {
			return err
		}
		for _, k := range sortedKeys(d.Params) {
			if !refs[k] {
				return fmt.Errorf("%s.params.%s: declared but never used", at, k)
			}
		}
	}
	return nil
}

// noUse rejects use and with in a def's body: a def never expands another,
// so there is no recursion.
func noUse(ss []StepSpec, path string) error {
	for i := range ss {
		at := fmt.Sprintf("%s[%d]", path, i)
		if ss[i].Use != "" || ss[i].With != nil {
			return fmt.Errorf("%s: a def can't use another def", at)
		}
		for j := range ss[i].Choose {
			if err := noUse(ss[i].Choose[j].Do, fmt.Sprintf("%s.choose[%d].do", at, j)); err != nil {
				return err
			}
		}
		for j := range ss[i].Branches {
			if err := noUse(ss[i].Branches[j], fmt.Sprintf("%s.branches[%d]", at, j)); err != nil {
				return err
			}
		}
	}
	return nil
}

// countSteps counts a list's steps as the rule compiler does, nested lists
// included.
func countSteps(ss []StepSpec) int {
	n := len(ss)
	for i := range ss {
		for j := range ss[i].Choose {
			n += countSteps(ss[i].Choose[j].Do)
		}
		for j := range ss[i].Branches {
			n += countSteps(ss[i].Branches[j])
		}
	}
	return n
}

type expander struct {
	defs map[string]DefSpec
	used map[string]bool
}

// list copies a rule's step list with every use expanded. n counts the
// rule's steps so far, and expansion stops at the cap rather than build
// a tree the compiler would reject.
func (e *expander) list(ss []StepSpec, path string, n *int) ([]StepSpec, error) {
	if ss == nil {
		return nil, nil
	}
	out := make([]StepSpec, 0, len(ss))
	for i := range ss {
		st := ss[i]
		at := fmt.Sprintf("%s[%d]", path, i)
		if st.Use == "" {
			if st.With != nil {
				return nil, fmt.Errorf("%s: with needs use", at)
			}
			*n++
			if *n > capRuleSteps {
				return nil, fmt.Errorf("%s: over the cap of %d steps", at, capRuleSteps)
			}
			if st.Choose != nil {
				ch := make([]ChoiceSpec, len(st.Choose))
				for j, c := range st.Choose {
					do, err := e.list(c.Do, fmt.Sprintf("%s.choose[%d].do", at, j), n)
					if err != nil {
						return nil, err
					}
					ch[j] = ChoiceSpec{Weight: c.Weight, Do: do}
				}
				st.Choose = ch
			}
			if st.Branches != nil {
				br := make([][]StepSpec, len(st.Branches))
				for j, b := range st.Branches {
					l, err := e.list(b, fmt.Sprintf("%s.branches[%d]", at, j), n)
					if err != nil {
						return nil, err
					}
					// An empty branch stays empty rather than becoming missing.
					if l == nil && b != nil {
						l = []StepSpec{}
					}
					br[j] = l
				}
				st.Branches = br
			}
			out = append(out, st)
			continue
		}
		bare := st
		bare.Use, bare.With = "", nil
		if !reflect.ValueOf(bare).IsZero() {
			return nil, fmt.Errorf("%s: a use step takes only with", at)
		}
		d, ok := e.defs[st.Use]
		if !ok {
			return nil, fmt.Errorf("%s: use %q: no such def", at, st.Use)
		}
		vals := make(map[string]Dist, len(d.Params))
		for k, v := range d.Params {
			vals[k] = v
		}
		for _, k := range sortedKeys(st.With) {
			if _, ok := d.Params[k]; !ok {
				return nil, fmt.Errorf("%s.with.%s: def %q has no such param", at, k, st.Use)
			}
			if st.With[k].Param != "" {
				return nil, fmt.Errorf("%s.with.%s: a value is a distribution, not a param", at, k)
			}
			vals[k] = st.With[k]
		}
		steps, err := substitute(d.Do, vals)
		if err != nil {
			return nil, fmt.Errorf("%s: use %q: %w", at, st.Use, err)
		}
		if *n += countSteps(steps); *n > capRuleSteps {
			return nil, fmt.Errorf("%s: use %q expands past the cap of %d steps", at, st.Use, capRuleSteps)
		}
		e.used[st.Use] = true
		out = append(out, steps...)
	}
	return out, nil
}

// substitute copies a def's body with each param replaced by its value. It
// works on the JSON: a param can only stand where a distribution does, and
// decoding the result strictly gives a copy that shares nothing with the def.
func substitute(do []StepSpec, vals map[string]Dist) ([]StepSpec, error) {
	v, err := mapParams(do, func(p string) (any, error) {
		return toJSONValue(vals[p])
	})
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out []StepSpec
	if err := strictUnmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// mapParams marshals v and calls f on each {"param": name} in it, putting
// what f returns in its place when that isn't nil.
func mapParams(v any, f func(name string) (any, error)) (any, error) {
	j, err := toJSONValue(v)
	if err != nil {
		return nil, err
	}
	return walkParams(j, "", func(_, name string) (any, error) { return f(name) })
}

func toJSONValue(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	if err := d.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// walkParams visits every {"param": name} object in a decoded JSON value.
// No other spec object has a lone "param" key.
func walkParams(v any, path string, f func(path, name string) (any, error)) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 1 {
			if name, ok := x["param"].(string); ok {
				r, err := f(path, name)
				if err != nil || r == nil {
					return v, err
				}
				return r, nil
			}
		}
		for _, k := range sortedKeys(x) {
			at := k
			if path != "" {
				at = path + "." + k
			}
			r, err := walkParams(x[k], at, f)
			if err != nil {
				return nil, err
			}
			x[k] = r
		}
	case []any:
		for i := range x {
			r, err := walkParams(x[i], path+"["+strconv.Itoa(i)+"]", f)
			if err != nil {
				return nil, err
			}
			x[i] = r
		}
	}
	return v, nil
}

func strayParams(s *Spec) error {
	j, err := toJSONValue(s)
	if err != nil {
		return err
	}
	_, err = walkParams(j, "", func(path, name string) (any, error) {
		return nil, fmt.Errorf("%s: param %q is outside a def", path, name)
	})
	return err
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
