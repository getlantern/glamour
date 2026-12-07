package glamour

import (
	"fmt"
	"strings"
)

// fieldStep compiles a step that changes a quic.initial unit's frames.
func (c *treeCompiler) fieldStep(s *StepSpec, at string) (step, error) {
	var st step
	var err error
	switch {
	case s.Split != nil:
		st.kind = sSplit
		sp := s.Split
		if sp.Field != "crypto" {
			return st, fmt.Errorf("%s.split.field: crypto, not %q", at, sp.Field)
		}
		if sp.Pieces == nil {
			return st, fmt.Errorf("%s.split.pieces: missing", at)
		}
		if st.count, err = compileDist(sp.Pieces, at+".split.pieces", c.nextID(), false); err != nil {
			return st, err
		}
		if st.count.lo < 1 || st.count.hi > capInitialPieces {
			return st, fmt.Errorf("%s.split.pieces: values must be 1–%d", at, capInitialPieces)
		}
		for _, pos := range sp.At {
			if pos != "tls.sni.middle" || st.sni {
				return st, fmt.Errorf("%s.split.at: this build knows tls.sni.middle, once, not %q", at, pos)
			}
			st.sni = true
		}
		if st.sni && st.count.lo < 2 {
			// The SNI cut is one of the extra pieces, so the growth bound
			// holds only when every draw asks for one.
			return st, fmt.Errorf("%s.split: at tls.sni.middle needs pieces of at least 2", at)
		}
	case s.Reorder != nil:
		st.kind = sReorder
		ro := s.Reorder
		switch ro.Field {
		case "crypto":
		case "frames":
			st.all = true
		default:
			return st, fmt.Errorf("%s.reorder.field: crypto or frames, not %q", at, ro.Field)
		}
		switch ro.Order {
		case "keep":
			st.order = orderKeep
		case "reverse":
			st.order = orderReverse
		case "shuffle":
			st.order = orderShuffle
		default:
			return st, fmt.Errorf("%s.reorder.order: keep, reverse or shuffle, not %q", at, ro.Order)
		}
	case s.Insert != nil:
		st.kind = sInsert
		in := s.Insert
		if in.Frame != "ping" {
			return st, fmt.Errorf("%s.insert.frame: this build inserts ping, not %q", at, in.Frame)
		}
		cnt := in.Count
		if cnt == nil {
			cnt = &Dist{Fixed: ptr(int64(1))}
		}
		if st.count, err = compileDist(cnt, at+".insert.count", c.nextID(), false); err != nil {
			return st, err
		}
		if st.count.lo < 0 || st.count.hi > capInitialPings {
			return st, fmt.Errorf("%s.insert.count: values must be 0–%d", at, capInitialPings)
		}
		switch in.At {
		case "", "random":
			st.at = atRandom
		case "start":
			st.at = atStart
		case "end":
			st.at = atEnd
		default:
			return st, fmt.Errorf("%s.insert.at: random, start or end, not %q", at, in.At)
		}
	case s.Pad != nil:
		st.kind = sPad
		pd := s.Pad
		if pd.Lead == nil && pd.Between == nil {
			return st, fmt.Errorf("%s.pad: needs lead or between", at)
		}
		for _, f := range []struct {
			d    *Dist
			what string
			out  **dist
		}{{pd.Lead, ".pad.lead", &st.count}, {pd.Between, ".pad.between", &st.between}} {
			if f.d == nil {
				continue
			}
			d, err := compileDist(f.d, at+f.what, c.nextID(), false)
			if err != nil {
				return st, err
			}
			if d.lo < 0 || d.hi > capInitialPad {
				return st, fmt.Errorf("%s%s: values must be 0–%d", at, f.what, capInitialPad)
			}
			*f.out = d
		}
	case s.Encode != nil:
		st.kind = sEncode
		en := s.Encode
		switch en.Field {
		case "crypto.offset":
		case "crypto.length":
			st.all = true
		default:
			return st, fmt.Errorf("%s.encode.field: crypto.offset or crypto.length, not %q", at, en.Field)
		}
		if en.Width == nil {
			return st, fmt.Errorf("%s.encode.width: missing", at)
		}
		if st.count, err = compileWidth(en.Width, at+".encode.width", c.nextID); err != nil {
			return st, err
		}
	}
	return st, nil
}

func ptr[T any](v T) *T { return &v }

// initialGrowthBound is a quic.initial tree's worst case.
type initialGrowthBound struct {
	growth int  // bytes the exact steps add
	pings  int  // PINGs inserted
	filler bool // pad or encode, which trim to the room
}

// initialBound bounds a quic.initial tree: each CRYPTO frame beyond those
// QUIC wrote costs a frame header, counted at minimal varints since encode
// is a filler, and each PING costs a byte.
func initialBound(l []step) initialGrowthBound { return walkBound(l, 0, 0) }

// walkBound bounds a list reached with extra frames already split off and
// pings already inserted. Splits never merge frames: a split to w pieces
// leaves max(w, n) frames of the n it found, so at most w−1 extra, and an
// SNI cut is one of those pieces unless the n frames already reach w, when
// it adds one more.
func walkBound(l []step, extra, pings int) initialGrowthBound {
	filler := false
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sSplit:
			w := int(st.count.hi) - 1
			if st.sni {
				extra = max(w, extra+1)
			} else {
				extra = max(w, extra)
			}
		case sInsert:
			pings += int(st.count.hi)
		case sPad, sEncode:
			filler = true
		case sChoose:
			var worst initialGrowthBound
			for _, br := range st.branches {
				o := walkBound(br, extra, pings)
				worst.growth = max(worst.growth, o.growth)
				worst.pings = max(worst.pings, o.pings)
				worst.filler = worst.filler || o.filler
			}
			worst.filler = worst.filler || filler
			return worst
		}
	}
	return initialGrowthBound{growth: extra*maxCryptoFrameHdr + pings, pings: pings, filler: filler}
}

// ruleInitial applies the first quic.initial rule that fires to the client
// Initial at the start of pkt, and returns the datagram to send: pkt
// itself when no rule fires, or when the tree doesn't fit or can't be
// built as drawn (§17.2 item 3). Short header packets return after one
// byte test.
func (f *flow) ruleInitial(out *Batch, pkt []byte) []byte {
	version, ok := clientInitial(pkt)
	if !ok {
		return pkt
	}
	f.initials++
	if f.ini == nil {
		f.ini = new(initialState)
	}
	s := f.ini
	o, ok := s.open(version, pkt, f.p.initRuleGrowth)
	if !ok {
		return pkt
	}
	_, carries := helloEnd(s.frames[:o.nf])
	var r *rule
	for _, c := range f.p.initRules {
		if c.carries && !carries || c.nth != (Span{}) && (int64(f.initials) < c.nth[0] || int64(f.initials) > c.nth[1]) {
			continue
		}
		if c.p == nil || int64(f.rng.Uint64()%100) < c.p.sample(f.rng, f.peer.seed) {
			r = c
			break
		}
	}
	if r == nil {
		return pkt
	}
	items := s.items[:copy(s.items[:], s.frames[:o.nf])]
	for i := range items {
		l := &s.layout[i]
		items[i].pad = l.pad
		if items[i].kind == 0x06 {
			items[i].ow, items[i].lw = l.ow, l.lw
		}
	}
	if items, ok = s.runList(r.do, items, f.rng, f.peer.seed); !ok {
		return pkt
	}
	need, ok := fitWidths(items, o.room)
	if !ok {
		return pkt
	}
	for i := range items {
		s.pads[i] = items[i].pad
	}
	n, ok := s.seal(&o, items, need, 0, pkt)
	if !ok {
		return pkt
	}
	b := out.claim()
	return b[:copy(b, s.out[:n])]
}

// runList applies a quic.initial step list to items, which live in
// s.items, drawing every value in tree order. It fails, so the Initial
// goes out as QUIC wrote it, when a step can't be built as drawn: too few
// positions to cut, or more frames than the cap.
func (s *initialState) runList(l []step, items []iframe, r *prng, seed uint64) ([]iframe, bool) {
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sSplit:
			var ok bool
			if items, ok = s.splitItems(st, items, r, seed); !ok {
				return nil, false
			}
		case sReorder:
			idx := s.pos[:0]
			for j := range items {
				if st.all || items[j].kind == 0x06 {
					idx = append(idx, j)
				}
			}
			switch st.order {
			case orderReverse:
				for a, b := 0, len(idx)-1; a < b; a, b = a+1, b-1 {
					items[idx[a]], items[idx[b]] = items[idx[b]], items[idx[a]]
				}
			case orderShuffle:
				for a := len(idx) - 1; a > 0; a-- {
					b := int(r.Uint64() % uint64(a+1))
					items[idx[a]], items[idx[b]] = items[idx[b]], items[idx[a]]
				}
			}
		case sInsert:
			for k := st.count.sample(r, seed); k > 0; k-- {
				if len(items) == capInitialFrames {
					return nil, false
				}
				at := 0
				switch st.at {
				case atEnd:
					at = len(items)
				case atRandom:
					at = int(r.Uint64() % uint64(len(items)+1))
				}
				items = append(items, iframe{})
				copy(items[at+1:], items[at:])
				items[at] = iframe{kind: 0x01}
			}
		case sPad:
			for j := range items {
				switch {
				case j == 0 && st.count != nil:
					items[j].pad = int(st.count.sample(r, seed))
				case j > 0 && st.between != nil:
					items[j].pad = int(st.between.sample(r, seed))
				}
			}
		case sEncode:
			for j := range items {
				if items[j].kind != 0x06 {
					continue
				}
				w := uint8(roundWidth(int(st.count.sample(r, seed))))
				if st.all {
					items[j].lw = w
				} else {
					items[j].ow = w
				}
			}
		case sChoose:
			v := int64(r.Uint64() % uint64(st.wsum))
			k := 0
			for ; k < len(st.weights)-1 && v >= st.weights[k]; k++ {
				v -= st.weights[k]
			}
			return s.runList(st.branches[k], items, r, seed)
		}
	}
	return items, true
}

// splitItems cuts the CRYPTO frames among items into the drawn number of
// pieces. Each frame's pieces take its place in the list, keep its varint
// widths, and the first keeps the PADDING before it. split records which
// frame each piece came from, so an empty frame or two frames at one offset
// can't take another frame's pieces.
func (s *initialState) splitItems(st *step, items []iframe, r *prng, seed uint64) ([]iframe, bool) {
	crypto := s.crypto[:0]
	for _, it := range items {
		if it.kind == 0x06 {
			crypto = append(crypto, it)
		}
	}
	if len(crypto) == 0 {
		// Nothing to cut into pieces: the tree can't be built as drawn.
		return nil, false
	}
	pieces, ok := s.split(st.count, st.sni, true, crypto, r, seed)
	if !ok {
		return nil, false
	}
	if len(pieces) == len(crypto) {
		return items, true
	}
	if len(items)-len(crypto)+len(pieces) > capInitialFrames {
		return nil, false
	}
	out := s.rebuilt[:0]
	pi, k := 0, 0
	for _, it := range items {
		if it.kind != 0x06 {
			out = append(out, it)
			continue
		}
		for first := true; pi < len(pieces) && int(s.src[pi]) == k; first = false {
			pc := pieces[pi]
			pc.ow, pc.lw = it.ow, it.lw
			if first {
				pc.pad = it.pad
			}
			out = append(out, pc)
			pi++
		}
		k++
	}
	if pi != len(pieces) {
		return nil, false
	}
	return s.items[:copy(s.items[:], out)], true
}

// clientInitial reports whether pkt starts with a client Initial packet,
// and its QUIC version.
func clientInitial(pkt []byte) (uint32, bool) {
	if len(pkt) == 0 || pkt[0]&0x80 == 0 {
		return 0, false
	}
	version, ok := longHeaderVersion(pkt)
	if !ok {
		return 0, false
	}
	initialType, _, ok := packetTypes(version)
	if !ok || longPacketType(pkt[0]) != initialType {
		return 0, false
	}
	return version, true
}

// initialStepString describes a quic.initial step, for Explain.
func initialStepString(st *step) string {
	switch st.kind {
	case sSplit:
		s := "split CRYPTO into " + distString(st.count) + " pieces"
		if st.sni {
			s += ", one cut inside the SNI"
		}
		return s
	case sReorder:
		what := "CRYPTO frames"
		if st.all {
			what = "frames"
		}
		return fmt.Sprintf("reorder %s %s", what, []string{"keep", "reverse", "shuffle"}[st.order])
	case sInsert:
		return fmt.Sprintf("insert %s PINGs at %s", distString(st.count), []string{"random", "start", "end"}[st.at])
	case sPad:
		var parts []string
		if st.count != nil {
			parts = append(parts, distString(st.count)+" PADDING bytes first")
		}
		if st.between != nil {
			parts = append(parts, distString(st.between)+" between frames")
		}
		return "pad " + strings.Join(parts, ", ")
	case sEncode:
		what := "offsets"
		if st.all {
			what = "lengths"
		}
		return fmt.Sprintf("encode CRYPTO %s as %s-byte varints", what, distString(st.count))
	}
	return stepNames[st.kind]
}

// allRules returns every rule in spec order.
func (p *Program) allRules() []*rule {
	all := make([]*rule, 0, len(p.rules)+len(p.initRules))
	i, j := 0, 0
	for i < len(p.rules) || j < len(p.initRules) {
		if j == len(p.initRules) || i < len(p.rules) && p.rules[i].index < p.initRules[j].index {
			all = append(all, p.rules[i])
			i++
		} else {
			all = append(all, p.initRules[j])
			j++
		}
	}
	return all
}
