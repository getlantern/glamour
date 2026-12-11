package glamour

import (
	"fmt"
	"slices"
	"strings"
)

// fieldStep compiles a step that changes a quic.initial unit's frames.
func (c *treeCompiler) fieldStep(s *StepSpec, at string) (step, error) {
	var st step
	var err error
	// dns.query's keys, which a quic.initial step would otherwise ignore
	// while they stay in the canonical JSON, where an older client's
	// parser refuses them.
	if in := s.Insert; in != nil && (in.Record != "" || in.Copy != "" || in.Name != "" || in.Type != nil || in.Class != nil ||
		in.UDPSize != nil || in.Version != nil || in.DO || in.Options != nil) {
		return st, fmt.Errorf("%s.insert: record, copy, name, type, class, udp_size, version, do and options are dns.query's", at)
	}
	if s.Pad != nil && s.Pad.Trail != nil {
		return st, fmt.Errorf("%s.pad: trail is dns.query's", at)
	}
	if en := s.Encode; en != nil && (en.Case != "" || en.Chain != nil || en.Via != "") {
		return st, fmt.Errorf("%s.encode: case, chain and via are dns.query's", at)
	}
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
		def := atRandom
		switch in.Frame {
		case "ping":
			if in.Largest != nil || in.Ranges != nil || in.Offset != nil || in.Size != nil || in.Fill != "" || in.ClientHello != nil {
				return st, fmt.Errorf("%s.insert: ping takes count and at", at)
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
		case "ack":
			st.frame, def = frameACK, atStart
			if in.Count != nil || in.Offset != nil || in.Size != nil || in.Fill != "" || in.ClientHello != nil {
				return st, fmt.Errorf("%s.insert: ack takes largest, ranges and at", at)
			}
			if in.Largest == nil {
				return st, fmt.Errorf("%s.insert.largest: missing", at)
			}
			if st.count, err = compileDist(in.Largest, at+".insert.largest", c.nextID(), false); err != nil {
				return st, err
			}
			if st.count.lo < fakeACKMin || st.count.hi >= 1<<30 {
				return st, fmt.Errorf("%s.insert.largest: values must be %d to 2^30−1, so the server tells it from a real ACK", at, fakeACKMin)
			}
			if in.Ranges != nil {
				if st.ranges, err = compileDist(in.Ranges, at+".insert.ranges", c.nextID(), false); err != nil {
					return st, err
				}
				if st.ranges.lo < 0 || st.ranges.hi > 4 {
					return st, fmt.Errorf("%s.insert.ranges: values must be 0–4", at)
				}
			}
		case "crypto":
			st.frame, def = frameCrypto, atBeforeCrypto
			if in.Count != nil || in.Largest != nil || in.Ranges != nil {
				return st, fmt.Errorf("%s.insert: crypto takes offset, size and fill or client_hello, and at", at)
			}
			if in.Offset == nil {
				return st, fmt.Errorf("%s.insert.offset: missing", at)
			}
			d, _, err := compileDecoy(in.Offset, in.Size, in.Fill, in.ClientHello, at+".insert", c.nextID)
			if err != nil {
				return st, err
			}
			st.decoy = &d
			if d.low {
				c.p.needsKey = true // its tag
			}
		default:
			return st, fmt.Errorf("%s.insert.frame: ping, ack or crypto, not %q", at, in.Frame)
		}
		switch in.At {
		case "":
			st.at = uint8(def)
		case "random":
			st.at = atRandom
		case "start":
			st.at = atStart
		case "end":
			st.at = atEnd
		case "before_crypto":
			st.at = atBeforeCrypto
		case "after_crypto":
			st.at = atAfterCrypto
		default:
			return st, fmt.Errorf("%s.insert.at: random, start, end, before_crypto or after_crypto, not %q", at, in.At)
		}
	case s.Tamper != nil:
		st.kind = sTamper
		t := s.Tamper
		if t.Field != "header.reserved_bits" {
			return st, fmt.Errorf("%s.tamper.field: this build tampers header.reserved_bits, not %q", at, t.Field)
		}
		switch t.Op {
		case "", "set":
			st.order = opSet
		case "or":
			st.order = opOr
		case "xor":
			st.order = opXor
		default:
			return st, fmt.Errorf("%s.tamper.op: set, or or xor, not %q", at, t.Op)
		}
		if t.Value == nil {
			return st, fmt.Errorf("%s.tamper.value: missing", at)
		}
		if st.count, err = compileDist(t.Value, at+".tamper.value", c.nextID(), false); err != nil {
			return st, err
		}
		if st.count.lo < 1 || st.count.hi > 3 {
			return st, fmt.Errorf("%s.tamper.value: header.reserved_bits takes 1–3", at)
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
	acks   int  // fake ACKs inserted
	decoys int  // decoy CRYPTO frames inserted
	filler bool // pad, encode or a decoy, which trim to the room
	engine bool // a fake ACK, decoy or tamper, which the server's normalizer undoes
	// crypto says an insert is placed before_crypto or after_crypto,
	// positions added with the engine forms, at their level.
	crypto bool
	low    bool // a decoy's offset may fall below 8192, levelLowDecoys
}

// initialBound bounds a quic.initial tree: each CRYPTO frame beyond those
// QUIC wrote costs a frame header, counted at minimal varints since encode
// is a filler, each PING costs a byte and each fake ACK capACKFrame.
func initialBound(l []step) initialGrowthBound { return walkBound(l, initialGrowthBound{}, 0) }

// walkBound bounds a list reached with b's counts so far and extra frames
// already split off. Splits never merge frames: a split to w pieces leaves
// max(w, n) frames of the n it found, so at most w−1 extra, and an SNI cut
// is one of those pieces unless the n frames already reach w, when it adds
// one more.
func walkBound(l []step, b initialGrowthBound, extra int) initialGrowthBound {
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
			b.crypto = b.crypto || st.at == atBeforeCrypto || st.at == atAfterCrypto
			switch st.frame {
			case framePing:
				b.pings += int(st.count.hi)
			case frameACK:
				b.acks++
				b.engine = true
			case frameCrypto:
				b.decoys++
				b.engine, b.filler = true, true
				b.low = b.low || st.decoy.low
			}
		case sTamper:
			b.engine = true
		case sPad, sEncode:
			b.filler = true
		case sChoose:
			var worst initialGrowthBound
			for _, br := range st.branches {
				o := walkBound(br, b, extra)
				worst.growth = max(worst.growth, o.growth)
				worst.pings = max(worst.pings, o.pings)
				worst.acks = max(worst.acks, o.acks)
				worst.decoys = max(worst.decoys, o.decoys)
				worst.filler = worst.filler || o.filler
				worst.engine = worst.engine || o.engine
				worst.crypto = worst.crypto || o.crypto
				worst.low = worst.low || o.low
			}
			return worst
		}
	}
	b.growth = extra*maxCryptoFrameHdr + b.pings + b.acks*capACKFrame
	return b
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
	s.tagK, s.dcid = f.k, o.h.dcid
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
	s.reserved, s.neng = 0, 0
	items, ok := s.runList(r.do, s.quicItems(o.nf), f.rng, f.peer.seed)
	if !ok {
		return pkt
	}
	need := 0
	if items, need, ok = s.fitItems(items, o.room); !ok && r.engine {
		// §17.2 item 3: a tree with engine steps that doesn't fit drops
		// its client_only steps and keeps the engine ones, with the values
		// the full tree drew.
		items, need, ok = s.fitItems(s.replayEngine(s.quicItems(o.nf)), o.room)
	}
	if !ok {
		return pkt
	}
	for i := range items {
		s.pads[i] = items[i].pad
	}
	n, ok := s.seal(&o, items, need, s.reserved&3, pkt)
	if !ok {
		return pkt
	}
	b := out.claim()
	return b[:copy(b, s.out[:n])]
}

// quicItems is the Initial's frames as QUIC wrote them, with their
// PADDING and varint widths, in s.items.
func (s *initialState) quicItems(nf int) []iframe {
	items := s.items[:copy(s.items[:], s.frames[:nf])]
	for i := range items {
		l := &s.layout[i]
		items[i].pad = l.pad
		if items[i].kind == 0x06 {
			items[i].ow, items[i].lw = l.ow, l.lw
		}
	}
	return items
}

// fitItems fits items to the room. Widths give way before a decoy does, as
// in initial's plan; a decoy that doesn't fit even at minimal widths is
// left out, latest first, and fitWidths starts again from the drawn
// widths, which are kept here. It fails when nothing is left to give.
func (s *initialState) fitItems(items []iframe, room int) ([]iframe, int, bool) {
	var widths [capInitialFrames][2]uint8
	for i := range items {
		widths[i] = [2]uint8{items[i].ow, items[i].lw}
	}
	need, ok := fitWidths(items, room)
	for !ok {
		j := -1
		for i := range items {
			if items[i].decoy > 0 && (j < 0 || items[i].decoy > items[j].decoy) {
				j = i
			}
		}
		if j < 0 {
			return items, 0, false
		}
		items = append(items[:j], items[j+1:]...)
		copy(widths[j:], widths[j+1:len(items)+1])
		for i := range items {
			items[i].ow, items[i].lw = widths[i][0], widths[i][1]
		}
		need, ok = fitWidths(items, room)
	}
	return items, need, true
}

// engineRec is what an engine step did in the full tree: a frame it
// inserted and where, or a tamper's op and value.
type engineRec struct {
	fr  iframe // insert: the frame, its bytes in s.ack or s.decoy
	at  uint8  // insert: the position
	rnd uint64 // insert at random: the draw
	op  uint8  // tamper
	v   byte   // tamper
	tam bool
}

// replayEngine applies the full tree's engine steps, as recorded, to the
// Initial as QUIC wrote it: no client_only step and no new draw.
func (s *initialState) replayEngine(items []iframe) []iframe {
	s.reserved = 0
	for _, e := range s.eng[:s.neng] {
		if e.tam {
			s.tamper(e.op, e.v)
			continue
		}
		at := insertAt(e.at, items, e.rnd)
		items = append(items, iframe{})
		copy(items[at+1:], items[at:])
		items[at] = e.fr
	}
	return items
}

func (s *initialState) tamper(op uint8, v byte) {
	switch op {
	case opSet:
		s.reserved = v
	case opOr:
		s.reserved |= v
	case opXor:
		s.reserved ^= v
	}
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
			n := int64(1)
			if st.frame == framePing {
				n = st.count.sample(r, seed)
			}
			for ; n > 0; n-- {
				var fr iframe
				switch st.frame {
				case framePing:
					fr = iframe{kind: 0x01}
				case frameACK:
					fr = s.fakeACK(st.count, st.ranges, r, seed)
				case frameCrypto:
					// A decoy goes only into the Initial carrying the
					// ClientHello's header, past its end and clear of other
					// decoys, where the normalizer looks for it (§3.4).
					// Like pad, it is a filler: otherwise it is left out.
					var ok bool
					if fr, ok = s.decoyItem(st.decoy, items, r, seed); !ok {
						continue
					}
				}
				if len(items) == capInitialFrames {
					return nil, false
				}
				var rnd uint64
				if st.at == atRandom {
					rnd = r.Uint64()
				}
				at := insertAt(st.at, items, rnd)
				items = append(items, iframe{})
				copy(items[at+1:], items[at:])
				items[at] = fr
				if st.frame != framePing {
					s.eng[s.neng] = engineRec{fr: fr, at: st.at, rnd: rnd}
					s.neng++
				}
			}
		case sTamper:
			v := byte(st.count.sample(r, seed))
			s.tamper(st.order, v)
			s.eng[s.neng] = engineRec{op: st.order, v: v, tam: true}
			s.neng++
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

// insertAt is where an insert step puts a frame among items; rnd is the
// draw for a random position.
func insertAt(where uint8, items []iframe, rnd uint64) int {
	switch where {
	case atStart:
		return 0
	case atRandom:
		return int(rnd % uint64(len(items)+1))
	case atBeforeCrypto:
		for j := range items {
			if items[j].kind == 0x06 {
				return j
			}
		}
	case atAfterCrypto:
		for j := len(items) - 1; j >= 0; j-- {
			if items[j].kind == 0x06 {
				return j + 1
			}
		}
	}
	return len(items)
}

// decoyItem builds a decoy CRYPTO frame for a unit carrying the
// ClientHello's header, placed past the ClientHello's end and the decoys
// already in items. It reports false when the unit lacks the header, the
// tree already holds every decoy it may, or the decoy would run past the
// crypto stream's cap.
func (s *initialState) decoyItem(d *decoyCfg, items []iframe, r *prng, seed uint64) (iframe, bool) {
	end, ok := helloEnd(items)
	if !ok || carriesPastHello(items, end) {
		return iframe{}, false
	}
	var spans [capInitialDecoys][2]int
	placed := spans[:0]
	for _, it := range items {
		if it.decoy > 0 {
			placed = append(placed, [2]int{it.off, it.off + len(it.data)})
		}
	}
	if len(placed) == capInitialDecoys {
		return iframe{}, false
	}
	fr, ok := placeDecoy(s.decoyFrame(len(placed), d, r, seed), end, placed)
	if ok {
		s.tagDecoy(&fr, d)
	}
	fr.decoy = int8(len(placed) + 1)
	return fr, ok
}

// splitItems cuts the CRYPTO frames among items into the drawn number of
// pieces. Each frame's pieces take its place in the list, keep its varint
// widths, and the first keeps the PADDING before it. split records which
// frame each piece came from, so an empty frame or two frames at one offset
// can't take another frame's pieces.
func (s *initialState) splitItems(st *step, items []iframe, r *prng, seed uint64) ([]iframe, bool) {
	crypto := s.crypto[:0]
	for _, it := range items {
		if it.kind == 0x06 && it.decoy == 0 {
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
		if it.kind != 0x06 || it.decoy > 0 {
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
		at := []string{"random", "start", "end", "before_crypto", "after_crypto"}[st.at]
		switch st.frame {
		case frameACK:
			s := "insert a fake ACK, largest " + distString(st.count)
			if st.ranges != nil {
				s += ", " + distString(st.ranges) + " more ranges"
			}
			return s + ", at " + at + " (engine)"
		case frameCrypto:
			d := st.decoy
			what := "a decoy ClientHello"
			switch {
			case d.hello != nil:
			case d.zero:
				what = distString(d.size) + " zero bytes"
			default:
				what = distString(d.size) + " random bytes"
			}
			return fmt.Sprintf("insert a decoy CRYPTO frame of %s at offset %s, %s (engine)", what, distString(d.offset), at)
		}
		return fmt.Sprintf("insert %s PINGs at %s", distString(st.count), at)
	case sTamper:
		return fmt.Sprintf("tamper header.reserved_bits: %s %s (engine)", []string{"set", "or", "xor"}[st.order], distString(st.count))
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
	all := make([]*rule, 0, len(p.rules)+len(p.initRules)+len(p.dnsRules)+len(p.tlsRules))
	all = append(append(append(append(all, p.rules...), p.initRules...), p.dnsRules...), p.tlsRules...)
	slices.SortFunc(all, func(a, b *rule) int { return a.index - b.index })
	return all
}
