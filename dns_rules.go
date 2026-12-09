package glamour

import "fmt"

// dnsStep compiles a step that changes a dns.query unit (§17.6).
func (c *treeCompiler) dnsStep(s *StepSpec, at string) (step, error) {
	st := step{dns: &dnsStep{}}
	d := st.dns
	var err error
	rangeDist := func(v *Dist, path string, lo, hi int64) (*dist, error) {
		if v == nil {
			return nil, fmt.Errorf("%s: missing", path)
		}
		out, err := compileDist(v, path, c.nextID(), false)
		if err != nil {
			return nil, err
		}
		if out.lo < lo || out.hi > hi {
			return nil, fmt.Errorf("%s: values must be %d–%d", path, lo, hi)
		}
		return out, nil
	}
	switch {
	case s.Insert != nil:
		st.kind = sInsert
		in := s.Insert
		if in.Frame != "" || in.At != "" || in.Largest != nil || in.Ranges != nil || in.Offset != nil || in.Size != nil || in.Fill != "" || in.ClientHello != nil {
			return st, fmt.Errorf("%s.insert: frame, at, largest, ranges, offset, size, fill and client_hello are quic.initial's; dns.query takes a record", at)
		}
		switch in.Record {
		case "question":
			d.kind = dnsQuestion
			if in.UDPSize != nil || in.Version != nil || in.DO || in.Options != nil {
				return st, fmt.Errorf("%s.insert: udp_size, version, do and options belong to an opt record", at)
			}
			switch {
			case in.Copy != "" && in.Name != "":
				return st, fmt.Errorf("%s.insert: copy or name, not both", at)
			case in.Copy == "pointer":
				d.copy = copyPointer
			case in.Copy == "labels":
				d.copy = copyLabels
			case in.Copy != "":
				return st, fmt.Errorf("%s.insert.copy: pointer or labels, not %q", at, in.Copy)
			case in.Name != "":
				d.copy = copyName
				if d.name, err = encodeQName(in.Name); err != nil {
					return st, fmt.Errorf("%s.insert.name: %w", at, err)
				}
			default:
				return st, fmt.Errorf("%s.insert: a question needs copy (pointer or labels) or name", at)
			}
			d.count = &dist{kind: distFixed, lo: 1, hi: 1}
			if in.Count != nil {
				if d.count, err = rangeDist(in.Count, at+".insert.count", 1, capDNSQuestions); err != nil {
					return st, err
				}
			}
			if in.Type != nil {
				if d.qtype, err = rangeDist(in.Type, at+".insert.type", 0, 65535); err != nil {
					return st, err
				}
			}
			if in.Class != nil {
				if d.qclass, err = rangeDist(in.Class, at+".insert.class", 0, 65535); err != nil {
					return st, err
				}
			}
		case "opt":
			d.kind = dnsOPT
			if in.Copy != "" || in.Name != "" || in.Count != nil || in.Type != nil || in.Class != nil {
				return st, fmt.Errorf("%s.insert: copy, name, count, type and class belong to a question", at)
			}
			d.udpSize = &dist{kind: distFixed, lo: 1232, hi: 1232}
			if in.UDPSize != nil {
				if d.udpSize, err = rangeDist(in.UDPSize, at+".insert.udp_size", 0, 65535); err != nil {
					return st, err
				}
			}
			d.version = &dist{kind: distFixed}
			if in.Version != nil {
				if d.version, err = rangeDist(in.Version, at+".insert.version", 0, 255); err != nil {
					return st, err
				}
			}
			d.do = in.DO
			if len(in.Options) > capDNSOptions {
				return st, fmt.Errorf("%s.insert.options: at most %d", at, capDNSOptions)
			}
			for j, o := range in.Options {
				var oc dnsOptCfg
				if oc.code, err = rangeDist(o.Code, fmt.Sprintf("%s.insert.options[%d].code", at, j), 0, 65535); err != nil {
					return st, err
				}
				oc.size = &dist{kind: distFixed}
				if o.Size != nil {
					if oc.size, err = rangeDist(o.Size, fmt.Sprintf("%s.insert.options[%d].size", at, j), 0, capDNSOptSize); err != nil {
						return st, err
					}
				}
				d.options = append(d.options, oc)
			}
		default:
			return st, fmt.Errorf("%s.insert.record: question or opt, not %q", at, in.Record)
		}
	case s.Encode != nil:
		st.kind = sEncode
		en := s.Encode
		if en.Field != "question.name" {
			return st, fmt.Errorf("%s.encode.field: question.name, not %q", at, en.Field)
		}
		if en.Width != nil {
			return st, fmt.Errorf("%s.encode: width is quic.initial's", at)
		}
		switch {
		case en.Case != "" && en.Chain != nil:
			return st, fmt.Errorf("%s.encode: case or chain, one per step", at)
		case en.Case == "random":
			d.kind = dnsCase
			if en.Via != "" {
				return st, fmt.Errorf("%s.encode: via goes with chain", at)
			}
		case en.Case != "":
			return st, fmt.Errorf("%s.encode.case: random, not %q", at, en.Case)
		case en.Chain != nil:
			d.kind = dnsChain
			if d.depth, err = rangeDist(en.Chain, at+".encode.chain", 1, capDNSChain); err != nil {
				return st, err
			}
			switch en.Via {
			case "":
			case "answer":
				d.via = true
			default:
				return st, fmt.Errorf("%s.encode.via: answer, not %q", at, en.Via)
			}
		default:
			return st, fmt.Errorf("%s.encode: needs case or chain", at)
		}
	case s.Tamper != nil:
		st.kind = sTamper
		d.kind = dnsTamper
		tm := s.Tamper
		f, ok := dnsHeaderFields[tm.Field]
		if !ok {
			return st, fmt.Errorf("%s.tamper.field: header.flags, header.qdcount, header.ancount, header.nscount or header.arcount, not %q (the ID is never changed, so a response still matches)", at, tm.Field)
		}
		d.field = f
		switch tm.Op {
		case "", "set":
			d.op = opSet
		case "or":
			d.op = opOr
		case "xor":
			d.op = opXor
		default:
			return st, fmt.Errorf("%s.tamper.op: set, or or xor, not %q", at, tm.Op)
		}
		if d.value, err = rangeDist(tm.Value, at+".tamper.value", 0, 65535); err != nil {
			return st, err
		}
	case s.Pad != nil:
		st.kind = sPad
		d.kind = dnsTrail
		if s.Pad.Lead != nil || s.Pad.Between != nil {
			return st, fmt.Errorf("%s.pad: lead and between are quic.initial's; dns.query takes trail", at)
		}
		if d.count, err = rangeDist(s.Pad.Trail, at+".pad.trail", 1, capDNSTrail); err != nil {
			return st, err
		}
	default:
		return st, fmt.Errorf("%s: %w", at, errDNSUnit)
	}
	return st, nil
}

// dnsGrowthBound is a dns.query tree's worst case: the bytes it adds apart
// from copies of the query's own name, and how many such copies.
type dnsGrowthBound struct {
	growth, copies int
}

func dnsBound(l []step) dnsGrowthBound {
	var b dnsGrowthBound
	for i := range l {
		st := &l[i]
		if st.kind == sChoose {
			var worst dnsGrowthBound
			for _, br := range st.branches {
				o := dnsBound(br)
				worst.growth = max(worst.growth, o.growth)
				worst.copies = max(worst.copies, o.copies)
			}
			b.growth += worst.growth
			b.copies += worst.copies
			continue
		}
		d := st.dns
		switch d.kind {
		case dnsQuestion:
			n := int(d.count.hi)
			switch d.copy {
			case copyPointer:
				b.growth += n * (2 + 4)
			case copyLabels:
				b.growth += n * 4
				b.copies += n
			case copyName:
				b.growth += n * (len(d.name) + 4)
			}
		case dnsOPT:
			b.growth += 11
			for _, o := range d.options {
				b.growth += 4 + int(o.size.hi)
			}
		case dnsChain:
			// The links, the first question's pointer in place of its
			// labels (which move, so add nothing), and the answer.
			b.growth += 2 * int(d.depth.hi)
			if d.via {
				b.growth += 2 + 10 + 4
			}
		case dnsTrail:
			b.growth += int(d.count.hi)
		}
	}
	return b
}

// dnsStepString describes a dns.query step for Explain.
func dnsStepString(d *dnsStep) string {
	switch d.kind {
	case dnsQuestion:
		what := map[uint8]string{copyPointer: "the name as a pointer", copyLabels: "the name spelled out"}[d.copy]
		if d.copy == copyName {
			what = "another name"
		}
		s := fmt.Sprintf("insert %s question(s): %s", distString(d.count), what)
		if d.qtype != nil {
			s += ", type " + distString(d.qtype)
		}
		if d.qclass != nil {
			s += ", class " + distString(d.qclass)
		}
		return s
	case dnsOPT:
		s := fmt.Sprintf("insert an OPT record, UDP size %s, version %s, %d option(s)", distString(d.udpSize), distString(d.version), len(d.options))
		if d.do {
			s += ", DO"
		}
		return s
	case dnsCase:
		return "write the name in a random case per letter"
	case dnsChain:
		s := "write the name as a chain of " + distString(d.depth) + " pointers"
		if d.via {
			s += ", via an answer record"
		}
		return s
	case dnsTamper:
		f := map[uint8]string{dnsFlags: "flags", dnsQDCount: "qdcount", dnsANCount: "ancount", dnsNSCount: "nscount", dnsARCount: "arcount"}[d.field]
		return fmt.Sprintf("tamper header.%s %s %s", f, []string{"set", "or", "xor"}[d.op], distString(d.value))
	case dnsTrail:
		return "pad " + distString(d.count) + " trailing bytes"
	}
	return "?"
}
