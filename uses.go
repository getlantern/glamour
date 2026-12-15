package glamour

import (
	"slices"
	"strings"
)

// Uses lists the vocabulary entries (§17.3) the spec's rules and defs use,
// by their VocabEntry names, sorted: the units and timer event they fire
// on, their predicates, actions, frames, records, fields, positions and
// inject contents, low_decoy_offset when a decoy may sit below offset 8192,
// and defs when the spec declares any. Prelude, initial and framing are not
// rules and add nothing. A decoy CRYPTO insert with no at uses before_crypto,
// its default.
func (p *Program) Uses() []string { return slices.Clone(p.uses) }

// rulesUses computes Uses from the spec with its defs expanded.
func (p *Program) rulesUses(e *Spec, defs bool) []string {
	seen := map[string]bool{}
	if defs {
		seen["defs"] = true
	}
	for _, r := range p.initRules {
		if r.lowDecoys {
			seen["low_decoy_offset"] = true
		}
	}
	for i := range e.Rules {
		r := &e.Rules[i]
		unit := r.On.Unit
		if r.On.PeriodicMS != nil {
			unit = uTimer
		}
		if unit != "" {
			seen[unit] = true
		}
		if r.On.P != nil {
			seen["p"] = true
		}
		if w := r.On.Where; w != nil {
			for name, used := range map[string]bool{
				"flow_start":    w.FlowStart,
				"client_hello":  w.ClientHello,
				"every_packets": w.EveryPackets != nil,
				"after_idle_ms": w.AfterIdleMS != nil,
				"nth":           w.Nth != nil,
				"carries":       w.Carries != "",
			} {
				if used {
					seen[name] = true
				}
			}
		}
		stepsUses(r.Do, unit, seen)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func stepsUses(l []StepSpec, unit string, seen map[string]bool) {
	for i := range l {
		s := &l[i]
		switch {
		case s.Inject != nil:
			seen["inject"] = true
			c := &s.Inject.Content
			for name, used := range map[string]bool{
				"random":               c.Random != nil,
				"hex":                  c.Hex != nil,
				"template":             c.Template != nil,
				"quic_invalid_initial": c.QUICInvalidInitial != nil,
				"dns_query":            c.DNSQuery != nil,
				"stun_binding_request": c.STUNBindingRequest != nil,
				"utp_syn":              c.UTPSyn != nil,
			} {
				if used {
					seen[name] = true
				}
			}
		case s.Duplicate != nil:
			seen["duplicate"] = true
		case s.Drop != nil:
			seen["drop"] = true
		case s.Delay != nil:
			seen["delay"] = true
		case s.Choose != nil:
			seen["choose"] = true
			for j := range s.Choose {
				stepsUses(s.Choose[j].Do, unit, seen)
			}
		case s.Split != nil:
			seen["split"] = true
			for _, a := range s.Split.At {
				seen[a] = true
			}
		case s.Segment != nil:
			seen["segment"] = true
			for _, a := range s.Segment.At {
				seen[a] = true
			}
		case s.Reorder != nil:
			seen["reorder"] = true
		case s.Insert != nil:
			seen["insert"] = true
			in := s.Insert
			if unit == uDNS {
				seen[in.Record] = true
				break
			}
			seen[in.Frame] = true
			switch {
			case in.At == "before_crypto" || in.At == "after_crypto":
				seen[in.At] = true
			case in.At == "" && in.Frame == "crypto":
				seen["before_crypto"] = true
			}
		case s.Pad != nil:
			seen["pad"] = true
		case s.Encode != nil:
			seen["encode"] = true
			if s.Encode.Field == "question.name" {
				seen["question.name"] = true
			}
		case s.Tamper != nil:
			seen["tamper"] = true
			switch {
			case unit == uDNS && strings.HasPrefix(s.Tamper.Field, "header."):
				seen["header.dns"] = true
			case s.Tamper.Field == "header.reserved_bits":
				seen["header.reserved_bits"] = true
			}
		}
		for _, b := range s.Branches {
			stepsUses(b, unit, seen)
		}
	}
}
