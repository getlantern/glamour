package glamour

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Def caps (§5).
const (
	capDefs      = 16
	capDefParams = 8
)

// validName is the rule Parse applies to every key, plus a length cap, so
// a spec built in Go meets the same rule as one parsed from JSON.
// "messages" is reserved: Parse exempts the keys under it from that rule,
// for framing's message names.
func validName(s string) bool { return len(s) <= 32 && snakeCase(s) && s != "messages" }

// expandDefs returns s with each use step replaced by its def's steps, params
// substituted, and no defs: the spec Compile hashes and compiles (§17.3). s is
// left as it was. spans says, for each rule with a use, where its expanded
// steps came from.
func expandDefs(s *Spec) (out *Spec, spans map[int]string, err error) {
	if err := checkDefs(s.Defs); err != nil {
		return nil, nil, err
	}
	// Caps that bound expansion's work are checked before it runs.
	if len(s.Rules) > capRules {
		return nil, nil, fmt.Errorf("rules: %d rules, over the cap of %d", len(s.Rules), capRules)
	}
	e := expander{defs: s.Defs, used: map[string]bool{}, sizes: map[string]defSize{}}
	for name, d := range s.Defs {
		if e.sizes[name], err = sizeDef(d); err != nil {
			return nil, nil, err
		}
	}
	x := *s
	x.Defs = nil
	if s.Rules != nil {
		x.Rules = make([]RuleSpec, len(s.Rules))
		for i := range s.Rules {
			e.spans = nil
			n := 0
			r := s.Rules[i]
			if r.Do, err = e.list(s.Rules[i].Do, fmt.Sprintf("rules[%d].do", i), "do", &n); err != nil {
				return nil, nil, err
			}
			x.Rules[i] = r
			if len(e.spans) > 0 {
				if spans == nil {
					spans = map[int]string{}
				}
				sp := e.spans
				if len(sp) > 4 {
					sp = append(sp[:4:4], fmt.Sprintf("and %d more uses", len(sp)-4))
				}
				spans[i] = strings.Join(sp, ", ")
			}
		}
	}
	// Any param left is outside a def.
	if err := walkDists(reflect.ValueOf(&x).Elem(), "", func(path string, d *Dist) error {
		if d.Param != "" {
			return fmt.Errorf("%s: param %q is outside a def", path, d.Param)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	// A def's steps are checked where a rule uses them, so one no rule uses
	// would go unchecked.
	for _, name := range sortedKeys(s.Defs) {
		if !e.used[name] {
			return nil, nil, fmt.Errorf("defs.%s: no rule uses it, so its steps are never checked", name)
		}
	}
	return &x, spans, nil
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
			v := d.Params[k]
			if v.Param != "" {
				return fmt.Errorf("%s.params.%s: a default is a distribution, not a param", at, k)
			}
			// A default every use overrides is never substituted, so it is
			// checked here, as a distribution: its range is the place's
			// where it is used.
			if _, err := compileDist(&v, fmt.Sprintf("%s.params.%s", at, k), 0, true); err != nil {
				return err
			}
		}
		if len(d.Do) == 0 {
			return fmt.Errorf("%s.do: a def needs at least one step", at)
		}
		if err := noUse(d.Do, at+".do", 1); err != nil {
			return err
		}
		if n := countSteps(d.Do); n > capRuleSteps {
			return fmt.Errorf("%s.do: %d steps, over the cap of %d", at, n, capRuleSteps)
		}
		refs := map[string]bool{}
		if err := walkDists(reflect.ValueOf(d.Do), at+".do", func(path string, x *Dist) error {
			switch {
			case x.Param == "":
			case !x.paramAlone():
				return fmt.Errorf("%s: a param stands alone", path)
			case !hasKey(d.Params, x.Param):
				return fmt.Errorf("%s: param %q isn't declared in params", path, x.Param)
			default:
				refs[x.Param] = true
			}
			return nil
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

func hasKey[V any](m map[string]V, k string) bool { _, ok := m[k]; return ok }

// paramAlone reports whether a param is the distribution's only form, as
// Parse requires; a Dist built in Go could set more.
func (d *Dist) paramAlone() bool {
	return d.Fixed == nil && d.Uniform == nil && d.Choice == nil && d.Normal == nil && !d.MatchNext && !d.PerFlow
}

// noUse rejects use and with in a def's body: a def never expands another,
// so there is no recursion. It also bounds the body's depth, which a spec
// built in Go could make cyclic, before anything else walks it.
func noUse(ss []StepSpec, path string, depth int) error {
	if depth > capRuleDepth {
		return fmt.Errorf("%s: nested deeper than the cap of %d", path, capRuleDepth)
	}
	for i := range ss {
		at := fmt.Sprintf("%s[%d]", path, i)
		if ss[i].Use != "" || ss[i].With != nil {
			return fmt.Errorf("%s: a def can't use another def", at)
		}
		for j := range ss[i].Choose {
			if err := noUse(ss[i].Choose[j].Do, fmt.Sprintf("%s.choose[%d].do", at, j), depth+1); err != nil {
				return err
			}
		}
		for j := range ss[i].Branches {
			if err := noUse(ss[i].Branches[j], fmt.Sprintf("%s.branches[%d]", at, j), depth+1); err != nil {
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
	defs  map[string]DefSpec
	sizes map[string]defSize
	used  map[string]bool
	bytes int      // JSON bytes the uses so far have added
	spans []string // the current rule's expanded steps, by the use they came from
}

// list copies a rule's step list with every use expanded. path is the list
// as written and xpath as expanded, relative to its rule. n counts the
// rule's steps so far: expansion stops at the step cap, and at the spec
// size cap, rather than build what the compiler would reject.
func (e *expander) list(ss []StepSpec, path, xpath string, n *int) ([]StepSpec, error) {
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
			xat := fmt.Sprintf("%s[%d]", xpath, len(out))
			if st.Choose != nil {
				ch := make([]ChoiceSpec, len(st.Choose))
				for j, c := range st.Choose {
					do, err := e.list(c.Do, fmt.Sprintf("%s.choose[%d].do", at, j), fmt.Sprintf("%s.choose[%d].do", xat, j), n)
					if err != nil {
						return nil, err
					}
					c.Do = do
					ch[j] = c
				}
				st.Choose = ch
			}
			if st.Branches != nil {
				br := make([][]StepSpec, len(st.Branches))
				for j, b := range st.Branches {
					l, err := e.list(b, fmt.Sprintf("%s.branches[%d]", at, j), fmt.Sprintf("%s.branches[%d]", xat, j), n)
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
		for _, k := range sortedKeys(st.With) {
			if !hasKey(d.Params, k) {
				return nil, fmt.Errorf("%s.with.%s: def %q has no such param", at, k, st.Use)
			}
			if st.With[k].Param != "" {
				return nil, fmt.Errorf("%s.with.%s: a value is a distribution, not a param", at, k)
			}
		}
		if *n += countSteps(d.Do); *n > capRuleSteps {
			return nil, fmt.Errorf("%s: use %q expands past the cap of %d steps", at, st.Use, capRuleSteps)
		}
		// The bytes this use adds to the spec, exactly, before any copying:
		// the body as written, with each param's value in place of its
		// placeholder.
		sz := e.sizes[st.Use]
		add := sz.body
		for _, k := range sortedKeys(st.With) {
			n, err := jsonSize(st.With[k])
			if err != nil {
				return nil, fmt.Errorf("%s.with.%s: %w", at, k, err)
			}
			add += sz.refs[k] * (n - sz.dflt[k])
		}
		if e.bytes += add; e.bytes > capSpecBytes {
			return nil, fmt.Errorf("%s: use %q: %w", at, st.Use, errExpandCap)
		}
		steps := e.substitute(d, st.With)
		e.used[st.Use] = true
		first := len(out)
		out = append(out, steps...)
		if len(steps) == 1 {
			e.spans = append(e.spans, fmt.Sprintf("%s[%d] is use %q at %s", xpath, first, st.Use, at))
		} else {
			e.spans = append(e.spans, fmt.Sprintf("%s[%d] to %s[%d] are use %q at %s", xpath, first, xpath, len(out)-1, st.Use, at))
		}
	}
	return out, nil
}

// substitute copies a def's steps, sharing nothing with the def, and puts
// each param's value, from with or its default, in its place. The copy is
// exact: an empty list the author wrote stays, so the compiler judges the
// steps as written.
func (e *expander) substitute(d DefSpec, with map[string]Dist) []StepSpec {
	out := deepCopy(reflect.ValueOf(d.Do)).Interface().([]StepSpec)
	_ = walkDists(reflect.ValueOf(out), "", func(_ string, x *Dist) error {
		if x.Param == "" {
			return nil
		}
		v, ok := with[x.Param]
		if !ok {
			v = d.Params[x.Param]
		}
		*x = deepCopy(reflect.ValueOf(v)).Interface().(Dist)
		return nil
	})
	return out
}

// defSize is a def's size in canonical JSON (jsonSize): its body with every param at
// its default, and how often each param appears, so a use's size is known
// before it is expanded.
type defSize struct {
	body int
	refs map[string]int
	dflt map[string]int // each default's size
}

func sizeDef(d DefSpec) (defSize, error) {
	sz := defSize{refs: map[string]int{}, dflt: map[string]int{}}
	var err error
	if sz.body, err = jsonSize(d.Do); err != nil {
		return sz, err
	}
	for k, v := range d.Params {
		if sz.dflt[k], err = jsonSize(v); err != nil {
			return sz, err
		}
	}
	// The marshalled body holds placeholders: count each default instead.
	err = walkDists(reflect.ValueOf(d.Do), "", func(_ string, x *Dist) error {
		if x.Param == "" {
			return nil
		}
		ph, err := jsonSize(Dist{Param: x.Param})
		if err != nil {
			return err
		}
		sz.refs[x.Param]++
		sz.body += sz.dflt[x.Param] - ph
		return nil
	})
	return sz, err
}

// deepCopy copies a spec value, following pointers, slices and maps, and
// keeps nil and empty apart.
func deepCopy(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		n := reflect.New(v.Type().Elem())
		n.Elem().Set(deepCopy(v.Elem()))
		return n
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		n := reflect.New(v.Type()).Elem()
		n.Set(deepCopy(v.Elem()))
		return n
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		n := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			n.Index(i).Set(deepCopy(v.Index(i)))
		}
		return n
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		n := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			n.SetMapIndex(it.Key(), deepCopy(it.Value()))
		}
		return n
	case reflect.Struct, reflect.Array:
		n := reflect.New(v.Type()).Elem()
		n.Set(v)
		if v.Kind() == reflect.Array {
			for i := 0; i < v.Len(); i++ {
				n.Index(i).Set(deepCopy(v.Index(i)))
			}
			return n
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				n.Field(i).Set(deepCopy(v.Field(i)))
			}
		}
		return n
	}
	return v
}

var errExpandCap = fmt.Errorf("expands the spec past the %d-byte cap", capSpecBytes)

var distType = reflect.TypeOf(Dist{})

// walkDists calls f on every Dist in v, a spec value, with its JSON path.
// It sees typed fields only, never the raw JSON some fields hold. A Dist
// in a map is passed as a copy, so f can change only those it can reach
// by address.
func walkDists(v reflect.Value, path string, f func(path string, d *Dist) error) error {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return walkDists(v.Elem(), path, f)
	case reflect.Struct:
		if v.Type() == distType {
			if v.CanAddr() {
				return f(path, v.Addr().Interface().(*Dist))
			}
			d := v.Interface().(Dist)
			return f(path, &d)
		}
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
			if !sf.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = sf.Name
			}
			if path != "" {
				name = path + "." + name
			}
			if err := walkDists(v.Field(i), name, f); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil // raw JSON and bytes
		}
		for i := 0; i < v.Len(); i++ {
			if err := walkDists(v.Index(i), fmt.Sprintf("%s[%d]", path, i), f); err != nil {
				return err
			}
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			if err := walkDists(v.MapIndex(k), fmt.Sprintf("%s.%v", path, k), f); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
