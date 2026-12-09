package glamour

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"
)

const (
	tFlowStart = iota
	tClientHello
	tEvery
	tIdle
	tPeriodic
	tRule // a rule's inject step, which has no trigger of its own
)

const (
	cRandom = iota
	cHex
	cTemplate
	cInvalidInitial
	cDNS
	cSTUN
	cUTPSyn
)

type edit struct {
	at           int
	or, and, xor byte
}

type prelude struct {
	// trim ends a template's datagram where its variable tail does, and
	// natural is whether a template sets no size, so its datagram ends
	// where the template does.
	trim, natural bool
	// lay is a built-in content's layout when the spec's parameters
	// shape it (dns_query, quic_invalid_initial); see layout.
	lay *layer

	trig          uint8
	every         *dist
	idle          *dist
	periodic      *dist
	whileActiveNS int64

	count        *dist
	gap          *dist
	size         *dist // nil: natural size
	sizeFallback int

	content  uint8
	hex      []byte
	tmpl     *layer
	invVer   uint8
	invFixed uint32
	dcid     int
	scid     int
	dnsNames [][]byte
	qtype    uint16

	edits []edit
}

// maxSize is the largest datagram the rule can emit; wire bounds match_next.
func (pr *prelude) maxSize(wire int) int {
	switch pr.content {
	case cHex:
		return len(pr.hex)
	case cDNS, cSTUN, cUTPSyn:
		l := pr.layout()
		return l.hdrLen + l.tailMax
	}
	if pr.size.kind == distMatchNext {
		return wire
	}
	return int(pr.size.hi)
}

func (pr *prelude) tagged() bool { return pr.content == cTemplate && pr.tmpl.tagField >= 0 }

// longHeaderAtLeast1200 reports whether the rule can emit a long-header
// datagram of 1200 bytes or more, which a stock server answers.
func (pr *prelude) longHeaderAtLeast1200(wire int) bool {
	if pr.maxSize(wire) < minInitialLength {
		return false
	}
	// Which values can the first byte's top bit take before the edits?
	var can [2]bool
	switch pr.content {
	case cHex:
		can[pr.hex[0]>>7] = true
	case cTemplate, cSTUN, cUTPSyn, cDNS, cInvalidInitial:
		can = pr.layout().firstBit()
	default: // random content
		can = [2]bool{true, true}
	}
	// Then apply every edit to byte 0, in order, to each possible bit.
	for bit := byte(0); bit < 2; bit++ {
		if !can[bit] {
			continue
		}
		b := bit << 7
		for _, e := range pr.edits {
			if e.at == 0 {
				b = (b&e.and | e.or) ^ e.xor
			}
		}
		if b&0x80 != 0 {
			return true
		}
	}
	return false
}

// Trigger bounds. Durations are converted to nanoseconds, so an unbounded
// value would overflow into a deadline in the past and fire continuously.
const (
	maxTriggerMS    = 3600000
	maxEveryPackets = 1000000
)

var qtypes = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "SVCB": 64, "HTTPS": 65}

func (p *Program) compilePrelude(r *PreludeRule, nfields *int, nextID func() int) (*prelude, error) {
	pr := &prelude{}
	var err error
	switch r.When.Kind {
	case "flow_start":
		pr.trig = tFlowStart
	case "client_hello":
		pr.trig = tClientHello
	case "every_packets":
		pr.trig = tEvery
		if pr.every, err = compileDist(r.When.Every, "when.every_packets", nextID(), false); err != nil {
			return nil, err
		}
		if pr.every.lo < 1 || pr.every.hi > maxEveryPackets {
			return nil, fmt.Errorf("when.every_packets: must be 1–%d", maxEveryPackets)
		}
	case "after_idle_ms":
		pr.trig = tIdle
		if pr.idle, err = compileDist(r.When.AfterIdleMS, "when.after_idle_ms", nextID(), false); err != nil {
			return nil, err
		}
		if pr.idle.lo < 1 || pr.idle.hi > maxTriggerMS {
			return nil, fmt.Errorf("when.after_idle_ms: must be 1–%d", maxTriggerMS)
		}
	case "periodic_ms":
		pr.trig = tPeriodic
		if pr.periodic, err = compileDist(r.When.PeriodicMS, "when.periodic_ms", nextID(), false); err != nil {
			return nil, err
		}
		if pr.periodic.lo < int64(p.lim.minPeriodicMS) {
			return nil, fmt.Errorf("when.periodic_ms: %d is under the %d ms minimum (battery and radio)", pr.periodic.lo, p.lim.minPeriodicMS)
		}
		if pr.periodic.hi > maxTriggerMS {
			return nil, fmt.Errorf("when.periodic_ms: must be at most %d", maxTriggerMS)
		}
		if r.When.WhileActiveMS <= 0 || r.When.WhileActiveMS > capWhileActiveMS {
			return nil, fmt.Errorf("when: periodic rules need while_active_ms in 1–%d, so an idle tunnel goes quiet", capWhileActiveMS)
		}
		pr.whileActiveNS = int64(r.When.WhileActiveMS) * 1e6
	case "":
		return nil, errors.New("when: missing")
	default:
		return nil, fmt.Errorf("when: unknown trigger %q", r.When.Kind)
	}
	if err := p.compileInjection(pr, r, nfields, nextID); err != nil {
		return nil, err
	}
	return pr, nil
}

// compileInjection compiles what a prelude rule or a rule's inject step
// sends: its count, gap, size, content and edits. r.When is not read.
func (p *Program) compileInjection(pr *prelude, r *PreludeRule, nfields *int, nextID func() int) error {
	var err error
	one := int64(1)
	cnt := r.Count
	if cnt == nil {
		cnt = &Dist{Fixed: &one}
	}
	if pr.count, err = compileDist(cnt, "count", nextID(), false); err != nil {
		return err
	}
	if pr.count.lo < 0 || pr.count.hi > int64(p.lim.perTrigger) {
		return fmt.Errorf("count: must be 0–%d", p.lim.perTrigger)
	}
	if r.GapMS != nil {
		if pr.gap, err = compileDist(r.GapMS, "gap_ms", nextID(), false); err != nil {
			return err
		}
		if pr.gap.lo < 0 || pr.gap.hi > int64(p.lim.gapMS) {
			return fmt.Errorf("gap_ms: must be 0–%d", p.lim.gapMS)
		}
	}
	if r.Size != nil {
		if pr.size, err = compileDist(r.Size, "size", nextID(), true); err != nil {
			return err
		}
	}
	if r.SizeFallback != 0 && (pr.size == nil || pr.size.kind != distMatchNext) {
		return errors.New("size_fallback only applies to size match_next")
	}
	pr.sizeFallback = r.SizeFallback

	c := &r.Content
	kinds := 0
	for _, set := range []bool{c.Random != nil, c.Hex != nil, c.Template != nil, c.QUICInvalidInitial != nil, c.DNSQuery != nil, c.STUNBindingRequest != nil, c.UTPSyn != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("content: exactly one kind is required")
	}
	minSize := 1
	natural := false
	switch {
	case c.Random != nil:
		pr.content = cRandom
		if pr.size == nil {
			return errors.New("content random: needs a size")
		}
	case c.Hex != nil:
		pr.content = cHex
		b, err := hex.DecodeString(strings.TrimPrefix(*c.Hex, "0x"))
		if err != nil || len(b) == 0 {
			return errors.New("content hex: not valid non-empty hex")
		}
		pr.hex = b
		if pr.size != nil && !(pr.size.kind == distFixed && pr.size.lo == int64(len(b))) {
			return errors.New("content hex: size must be absent or equal to the byte length")
		}
		pr.size = nil
		natural = true
		if len(b) > p.lim.wire {
			return errors.New("content hex: longer than the wire cap")
		}
	case c.Template != nil:
		pr.content = cTemplate
		// The kinds first, so a kind templates don't take is named as
		// such rather than by what compiling it would trip on.
		for _, f := range c.Template {
			k, ok := fieldKinds[f.Kind]
			if !ok {
				continue // compileFields names an unknown kind
			}
			d := fieldKindByID[k]
			if !d.template {
				return fmt.Errorf("content template: field kind %s is not available in templates", d.name)
			}
			if d.templateOf != nil && f.Of != "" && !slices.Contains(d.templateOf, f.Of) {
				return fmt.Errorf("content template: a %s field must be of %s", d.name, strings.Join(d.templateOf, " or "))
			}
		}
		l, err := compileFields(c.Template, map[string]bool{}, nfields, true)
		if err != nil {
			return fmt.Errorf("content template: %w", err)
		}
		if l.tagField >= 0 {
			p.needsKey = true
		}
		p.level = max(p.level, l.level)
		pr.tmpl = l
		// A size must hold the longest tail; without one, the datagram
		// ends where the tail does.
		minSize = l.hdrLen + l.tailMax
		if pr.size == nil {
			n := int64(minSize)
			pr.size = &dist{kind: distFixed, lo: n, hi: n}
			pr.trim = l.tailMin != l.tailMax
			pr.natural = true
		}
	case c.QUICInvalidInitial != nil:
		pr.content = cInvalidInitial
		q := c.QUICInvalidInitial
		switch q.Version {
		case "reserved_random":
			pr.invVer = versionReservedRandom
		case "draft_random":
			pr.invVer = versionDraftRandom
		default:
			v, err := parseHexVersion(q.Version)
			if err != nil {
				return fmt.Errorf("content quic_invalid_initial: %w", err)
			}
			pr.invVer, pr.invFixed = versionFixed, v
		}
		if q.DCIDLen < 0 || q.DCIDLen > 20 || q.SCIDLen < 0 || q.SCIDLen > 20 {
			return errors.New("content quic_invalid_initial: connection IDs are 0–20 bytes")
		}
		pr.dcid, pr.scid = q.DCIDLen, q.SCIDLen
		minSize = invalidInitialHeaderLen(pr.dcid, pr.scid) + 1
		l, err := compileLayout(invalidInitialLayout(pr.invVer, pr.invFixed, pr.dcid, pr.scid))
		if err != nil {
			return fmt.Errorf("content quic_invalid_initial: layout: %w", err)
		}
		pr.lay = l
		if pr.size == nil {
			return errors.New("content quic_invalid_initial: needs a size")
		}
	case c.DNSQuery != nil:
		pr.content = cDNS
		natural = true
		if len(c.DNSQuery.Names) == 0 || len(c.DNSQuery.Names) > 16 {
			return errors.New("content dns_query: needs 1–16 names")
		}
		for _, n := range c.DNSQuery.Names {
			q, err := encodeQName(n)
			if err != nil {
				return fmt.Errorf("content dns_query: %w", err)
			}
			pr.dnsNames = append(pr.dnsNames, q)
		}
		pr.qtype = 1
		if len(c.DNSQuery.QType) > 0 {
			var s string
			var n uint16
			if json.Unmarshal(c.DNSQuery.QType, &s) == nil {
				t, ok := qtypes[strings.ToUpper(s)]
				if !ok {
					return fmt.Errorf("content dns_query: unknown qtype %q", s)
				}
				pr.qtype = t
			} else if json.Unmarshal(c.DNSQuery.QType, &n) == nil && n != 0 {
				pr.qtype = n
			} else {
				return errors.New("content dns_query: qtype must be a name or a number")
			}
		}
		l, err := compileLayout(dnsLayout(pr.dnsNames, pr.qtype))
		if err != nil {
			return fmt.Errorf("content dns_query: layout: %w", err)
		}
		pr.lay = l
	case c.STUNBindingRequest != nil:
		pr.content = cSTUN
		natural = true
	case c.UTPSyn != nil:
		pr.content = cUTPSyn
		natural = true
	}
	if natural && pr.size != nil {
		return errors.New("size: this content kind has a natural size, so size must be absent")
	}
	if natural {
		if n := pr.maxSize(p.lim.wire); n > p.lim.wire {
			return fmt.Errorf("content: %d-byte datagrams exceed the %d-byte wire cap", n, p.lim.wire)
		}
	}
	if pr.size != nil && pr.size.kind != distMatchNext {
		if pr.size.lo < int64(minSize) || pr.size.hi > int64(p.lim.wire) {
			return fmt.Errorf("size: must be %d–%d for this content", minSize, p.lim.wire)
		}
	}
	if pr.content == cInvalidInitial && pr.size.hi > int64(invalidInitialHeaderLen(pr.dcid, pr.scid)+16383) {
		return errors.New("size: too long for a two-byte QUIC length")
	}
	if pr.size != nil && pr.size.kind == distMatchNext {
		if pr.sizeFallback == 0 {
			pr.sizeFallback = 1280
		}
		if pr.sizeFallback < minSize || pr.sizeFallback > p.lim.wire {
			return fmt.Errorf("size_fallback: must be %d–%d", minSize, p.lim.wire)
		}
	}
	for _, e := range r.Set {
		if e.Byte < 0 || e.Byte >= p.lim.wire {
			return fmt.Errorf("set: byte %d out of range", e.Byte)
		}
		ed := edit{at: e.Byte, and: 0xff}
		ops := 0
		for _, op := range []struct {
			v   *int
			dst *byte
		}{{e.Or, &ed.or}, {e.And, &ed.and}, {e.Xor, &ed.xor}} {
			if op.v == nil {
				continue
			}
			if *op.v < 0 || *op.v > 255 {
				return errors.New("set: values are bytes, 0–255")
			}
			*op.dst = byte(*op.v)
			ops++
		}
		if ops == 0 {
			return errors.New("set: needs or, and or xor")
		}
		if pr.content == cTemplate && pr.tmpl.tagField >= 0 {
			return errors.New("set: cannot edit a tagged template, which would break its tag")
		}
		pr.edits = append(pr.edits, ed)
	}
	if pr.content == cTemplate {
		// A length field must hold every size the rule can produce, or the
		// value written is truncated and the server can't match it.
		// The sizes the rule's datagrams can have: match_next's floor is
		// the longest tail (drawSize), a trimmed one ends at its shortest.
		lo, hi := pr.size.lo, pr.size.hi
		switch {
		case pr.size.kind == distMatchNext:
			lo, hi = int64(pr.tmpl.hdrLen+pr.tmpl.tailMax), int64(p.lim.wire)
		case pr.trim:
			lo = int64(pr.tmpl.hdrLen + pr.tmpl.tailMin)
		}
		for _, f := range pr.tmpl.fields {
			if f.kind != fLength {
				continue
			}
			if pr.tmpl.legacyLength(&f) {
				// As before glamour_v1.6.
				if uint64(hi+f.adjust) > f.mask() {
					return fmt.Errorf("content template: length field %q is too narrow for %d-byte datagrams", f.name, hi)
				}
				continue
			}
			// The value the writer gives at each end must fit, and never be
			// negative; lengths grow with the size, so the ends suffice.
			if _, ok := f.lengthAt(int(lo)); !ok {
				return fmt.Errorf("content template: length field %q can't hold the lengths of %d–%d-byte datagrams", f.name, lo, hi)
			}
			if _, ok := f.lengthAt(int(hi)); !ok {
				return fmt.Errorf("content template: length field %q can't hold the lengths of %d–%d-byte datagrams", f.name, lo, hi)
			}
		}
	}
	return nil
}

// checkPreludeBudget bounds the time one write can block in gaps.
func (p *Program) checkPreludeBudget() error {
	var perWrite int64
	for i, pr := range p.preludes {
		var g int64
		if pr.gap != nil {
			g = pr.gap.hi
		}
		block := pr.count.hi * g
		if pr.trig == tPeriodic {
			if block > int64(p.lim.gapMS) {
				return fmt.Errorf("prelude[%d]: count × gap_ms can block for %d ms, over the %d ms cap", i, block, p.lim.gapMS)
			}
			continue
		}
		perWrite += block
	}
	if perWrite > int64(p.lim.gapMS) {
		return fmt.Errorf("prelude: gaps can block one write for %d ms, over the %d ms cap", perWrite, p.lim.gapMS)
	}
	return nil
}

func encodeQName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("name %q: must be 1–253 characters", name)
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("name %q: labels are 1–63 characters", name)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

// sized reports whether the rule draws its datagrams' size, rather than
// the content kind fixing it.
func (pr *prelude) sized() bool {
	switch pr.content {
	case cHex, cDNS, cSTUN, cUTPSyn:
		return false
	}
	return true
}

// generate builds one prelude datagram into buf (capacity capWire) and
// returns its length, or 0 if the datagram would not fit.
func (pr *prelude) generate(buf []byte, f *flow, next []byte, now int64) int {
	n := 0
	if pr.sized() {
		n = pr.drawSize(f, next)
	}
	return pr.build(buf, f, n, now)
}

// build writes one datagram of n bytes, an already drawn size that only
// sized content uses, and returns its length, or 0 if it would not fit.
func (pr *prelude) build(buf []byte, f *flow, n int, now int64) int {
	switch pr.content {
	case cHex:
		n = copy(buf, pr.hex)
	case cDNS:
		name := pr.dnsNames[f.rng.Uint64()%uint64(len(pr.dnsNames))]
		n = 12 + len(name) + 4
		f.rng.fill(buf[:2])
		binary.BigEndian.PutUint16(buf[2:], 0x0100) // standard query, recursion desired
		binary.BigEndian.PutUint16(buf[4:], 1)
		clear(buf[6:12])
		copy(buf[12:], name)
		binary.BigEndian.PutUint16(buf[12+len(name):], pr.qtype)
		binary.BigEndian.PutUint16(buf[14+len(name):], 1) // IN
	case cSTUN:
		n = 20
		binary.BigEndian.PutUint16(buf[0:], 0x0001) // Binding Request
		binary.BigEndian.PutUint16(buf[2:], 0)
		binary.BigEndian.PutUint32(buf[4:], 0x2112a442) // magic cookie
		f.rng.fill(buf[8:20])
	case cUTPSyn:
		n = 20
		buf[0], buf[1] = 4<<4|1, 0
		binary.BigEndian.PutUint16(buf[2:], uint16(f.rng.Uint64()))
		binary.BigEndian.PutUint32(buf[4:], uint32((now-f.clk.start)/1e3))
		binary.BigEndian.PutUint32(buf[8:], 0)
		binary.BigEndian.PutUint32(buf[12:], 1<<20)
		binary.BigEndian.PutUint16(buf[16:], 1)
		binary.BigEndian.PutUint16(buf[18:], 0)
	default:
		if n <= 0 || n > len(buf) {
			return 0
		}
		f.rng.fill(buf[:n])
		switch pr.content {
		case cInvalidInitial:
			v := pr.invFixed
			switch pr.invVer {
			case versionReservedRandom:
				v = randomReservedVersion(f.rng)
			case versionDraftRandom:
				v = randomDraftVersion(f.rng)
			}
			writeInvalidInitial(buf[:n], v, pr.dcid, pr.scid)
		case cTemplate:
			n = pr.tmpl.writeTemplate(buf[:n], f, now, pr.trim)
		}
	}
	for _, e := range pr.edits {
		if e.at < n {
			buf[e.at] = (buf[e.at]&e.and | e.or) ^ e.xor
		}
	}
	return n
}

func (pr *prelude) drawSize(f *flow, next []byte) int {
	if pr.size.kind == distMatchNext {
		n := len(next)
		lo := 1
		switch pr.content {
		case cInvalidInitial:
			lo = invalidInitialHeaderLen(pr.dcid, pr.scid) + 1
		case cTemplate:
			lo = pr.tmpl.hdrLen + pr.tmpl.tailMax // room for the longest tail
		}
		if n < lo || n > f.p.lim.wire {
			n = pr.sizeFallback
		}
		return n
	}
	return int(pr.size.sample(f.rng, f.peer.seed))
}

// writeTemplate fills the template's fields into an already random datagram.
// writeTemplate writes the template's fields into d, which holds random
// bytes, and returns the datagram's length: len(d), or with trim where the
// tail ends. The tail is drawn first, since lengths and the tag cover it.
func (l *layer) writeTemplate(d []byte, f *flow, now int64, trim bool) int {
	if len(l.tail) > 0 {
		var sel [capFields]uint8
		l.drawTail(f.rng, &sel)
		end := l.putTail(d, l.hdrLen, &sel)
		if trim {
			d = d[:end]
		}
	}
	for i := range l.fields {
		fl := &l.fields[i]
		switch fl.kind {
		case fConst:
			if fl.cmask != 0 {
				putField(d, fl, getField(d, fl)&^fl.cmask|fl.value)
			} else {
				putField(d, fl, fl.value)
			}
		case fHex:
			copy(d[fl.byteOff():], fl.hex)
		case fTimestamp:
			putField(d, fl, f.clk.stamp(fl, now))
		case fLength:
			putField(d, fl, fl.encodeLen(lengthValue(fl, len(d))))
		}
	}
	if l.tagField >= 0 {
		writeTag(d, &l.fields[l.tagField], f.k)
	}
	return len(d)
}

// drawTail draws each choice's option into sel, in the tail's order, and
// returns the tail's length. Only a choice of more than one option draws.
func (l *layer) drawTail(r *prng, sel *[capFields]uint8) int {
	n := 0
	for i := range l.tail {
		fl := &l.tail[i]
		if fl.kind != fChoice {
			n += fl.width()
			continue
		}
		sel[i] = 0
		if len(fl.opts) > 1 {
			sel[i] = uint8(r.Uint64() % uint64(len(fl.opts)))
		}
		n += len(fl.opts[sel[i]])
	}
	return n
}

// putTail writes the tail from byte at with sel's options, and returns
// where it ends. Random fields, and a masked const's free bits, keep d's
// bytes, which the caller has made random.
func (l *layer) putTail(d []byte, at int, sel *[capFields]uint8) int {
	for i := range l.tail {
		fl := &l.tail[i]
		switch fl.kind {
		case fChoice:
			at += copy(d[at:], fl.opts[sel[i]])
		case fHex:
			at += copy(d[at:], fl.hex)
		case fConst:
			n := fl.bits / 8
			v := fl.value
			if fl.cmask != 0 {
				v = beUint(d[at:at+n])&^fl.cmask | fl.value
			}
			putBE(d[at:at+n], v)
			at += n
		default: // random
			at += fl.bits / 8
		}
	}
	return at
}

// width is a fixed-width tail field's length in bytes.
func (f *field) width() int {
	if f.kind == fHex {
		return len(f.hex)
	}
	return f.bits / 8
}

// lengthValue is what a length field holds in a datagram of n bytes.
func lengthValue(f *field, n int) uint64 {
	v := int64(n)
	if f.lenOf == lenRest {
		v -= int64(f.restFrom())
	}
	return uint64(v + f.adjust)
}

// lengthAt is what a length field holds in a datagram of n bytes, as the
// writer computes it, and whether that is a value the field can hold: not
// negative, and within its width less a varint's two width bits. Unsigned,
// so no adjust overflows it.
func (f *field) lengthAt(n int) (uint64, bool) {
	base := int64(n)
	if f.lenOf == lenRest {
		base -= int64(f.restFrom())
	}
	if base < 0 || f.adjust < -base { // never -adjust, which overflows at its minimum
		return 0, false
	}
	v := uint64(base) + uint64(f.adjust)
	return v, f.holds(v)
}

// holds reports whether a length field can hold v: within its width, less
// a varint's two width bits.
func (f *field) holds(v uint64) bool {
	if f.varint {
		return v <= 1<<(f.bits-2)-1 // the top two bits give the width
	}
	return v <= f.mask()
}

// legacyLength is whether a length field keeps its checks from before
// glamour_v1.6: a plain length of the datagram in a template that uses
// none of levelFormatTail's elements, which truncates to its width.
func (l *layer) legacyLength(f *field) bool {
	return f.lenOf == lenDatagram && !f.varint && l.level < levelFormatTail
}

// restFrom is where the rest a length of rest counts begins: the first
// byte boundary at or after the field's end, so a bit field's own byte
// isn't counted.
func (f *field) restFrom() int { return (f.bitOff + f.bits + 7) / 8 }

// encodeLen writes a length as the field holds it: plain, or as a QUIC
// variable-length integer whose top two bits give the field's width.
func (f *field) encodeLen(v uint64) uint64 {
	if !f.varint {
		return v
	}
	code := uint64(bits.TrailingZeros(uint(f.bits / 8)))
	return code<<(f.bits-2) | v&(1<<(f.bits-2)-1)
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func putBE(b []byte, v uint64) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

// matchTemplate reports whether d is a datagram this tagged template rule
// produced: the server's test for a prelude it should drop, not forward.
func (pr *prelude) matchTemplate(d []byte, k *keys) bool {
	l := pr.tmpl
	// The prefix first, in O(fields), which rejects most junk; then the
	// tag, which sits before any tail, so without the key a datagram never
	// reaches the tail's scan.
	if l.tagField < 0 || !l.prefixMatches(d) || !checkTag(d, &l.fields[l.tagField], k) {
		return false
	}
	end, ok := l.tailEnd(d, l.hdrLen)
	// A naturally sized datagram ends where its template does, so one
	// with more after that is another rule's.
	return ok && (!pr.natural || end == len(d))
}

// checkInjectsRefused proves that a framed server never passes a prelude
// or a rule's inject to QUIC (§17.2 item 6). Such datagrams skip framing,
// so the server sees them on its framed path, and one its parse accepts
// would reach QUIC as junk, which a QUIC stack may answer with Version
// Negotiation. Only glamour's server parses an engine-class framing, so the
// check covers those. The parse refuses a datagram when the framing carries
// a tag the datagram doesn't (sameTag), when it is shorter than the
// framing's header, or when
// a bit the content always fixes contradicts a const bit of the wire header
// or leaves its message field at a value no message has. fixedBits says
// which bits those are, from each content kind's layout: random, time,
// size and key never fix a bit.
func (p *Program) checkInjectsRefused() error {
	n := len(p.preludes) + len(p.ruleInjects)
	if n == 0 || len(p.layers) == 0 {
		return nil
	}
	if p.class == StockCompatible {
		// The stock framing (salamander, gecko) takes any long enough
		// datagram, so its server, stock or glamour, passes these to QUIC.
		p.notes = append(p.notes, "a stock-compatible framing can't tell preludes and injects from framed data, so its server passes any long enough for its header to QUIC as scrambled junk, which a QUIC stack drops or, under salamander, may answer with Version Negotiation when one reads as a long header of 1200 bytes or more")
		return nil
	}
	if p.class != Engine {
		return nil
	}
	w := p.wire()
	check := func(pr *prelude, what string) error {
		// A tag is a hash of the datagram less its own bytes, under the
		// spec's key, so the framing's tag refuses anything it didn't
		// sign, except a template tag at the same offset and width,
		// which hashes the same bytes and passes.
		if p.wireTagged() && !sameTag(pr, w) {
			return nil
		}
		if pr.maxSize(p.lim.wire) < w.hdrLen {
			return nil // too short for the header, so never parsed
		}
		ones, zeros := pr.fixedBits(w.hdrLen)
		if refuses(p, w, ones, zeros) {
			return nil
		}
		if p.wireTagged() {
			return fmt.Errorf("%s: its tag sits where the framing's does, so the framing's tag accepts it, and the compiler can't prove the server refuses it rather than pass it to QUIC; move or resize one of the tags, or add a const header field this content contradicts", what)
		}
		return fmt.Errorf("%s: the compiler can't prove the server refuses this %s content as framed data rather than pass it to QUIC; give the framing a tag field, or a const header field this content contradicts", what, contentNames[pr.content])
	}
	for i, pr := range p.preludes {
		if err := check(pr, fmt.Sprintf("prelude[%d]", i)); err != nil {
			return err
		}
	}
	for _, pr := range p.ruleInjects {
		if err := check(pr, "a rule's inject"); err != nil {
			return err
		}
	}
	return nil
}

// sameTag reports whether pr is a tagged template whose tag has the wire
// tag's offset and width, so the framing's tag check accepts it.
func sameTag(pr *prelude, w *layer) bool {
	if !pr.tagged() {
		return false
	}
	a, b := pr.tmpl.fields[pr.tmpl.tagField], w.fields[w.tagField]
	return a.bitOff == b.bitOff && a.bits == b.bits
}

// fixedBits returns, for the first n bytes of every datagram pr sends, the
// bits that are always 1 (ones) and always 0 (zeros). A bit drawn at random,
// or set from the clock, the datagram's size or the key, is in neither.
func (pr *prelude) fixedBits(n int) (ones, zeros []byte) {
	ones, zeros = make([]byte, n), make([]byte, n)
	switch pr.content {
	case cHex:
		for i, v := range pr.hex[:min(len(pr.hex), n)] {
			ones[i], zeros[i] = v, ^v
		}
	default:
		// Every other content but random has a declared layout.
		if l := pr.layout(); l != nil {
			l.knownBits(ones, zeros)
		}
	}
	// set edits: and clears where its bit is 0, or sets where its bit is
	// 1, and xor flips what is known.
	for _, e := range pr.edits {
		if e.at >= n {
			continue
		}
		o, z := ones[e.at], zeros[e.at]
		o, z = o&e.and, z|^e.and
		o, z = o|e.or, z&^e.or
		ones[e.at], zeros[e.at] = o&^e.xor|z&e.xor, z&^e.xor|o&e.xor
	}
	return ones, zeros
}

// refuses reports whether the wire header's parse refuses every datagram
// whose header bits are 1 where ones has them and 0 where zeros does.
func refuses(p *Program, w *layer, ones, zeros []byte) bool {
	known := func(b int) (bool, bool) {
		m := byte(0x80) >> (b % 8)
		switch {
		case ones[b/8]&m != 0:
			return true, true
		case zeros[b/8]&m != 0:
			return false, true
		}
		return false, false
	}
	for b := 0; b < w.hdrLen*8; b++ {
		want, ok := constBit(w, b)
		if !ok {
			continue
		}
		if got, ok := known(b); ok && got != want {
			return true
		}
	}
	// A little-endian message field reads its bytes the other way round;
	// rather than mirror getField, it proves nothing.
	if w.msgField >= 0 && !w.fields[w.msgField].le {
		mf := w.fields[w.msgField]
		var v uint64
		for b := mf.bitOff; b < mf.bitOff+mf.bits; b++ {
			bit, ok := known(b)
			if !ok {
				return false
			}
			v <<= 1
			if bit {
				v |= 1
			}
		}
		for _, m := range p.msgs {
			if m.value == v {
				return false
			}
		}
		return true
	}
	return false
}
