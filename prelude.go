package glamour

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	case cDNS:
		n := 0
		for _, q := range pr.dnsNames {
			n = max(n, 12+len(q)+4)
		}
		return n
	case cSTUN, cUTPSyn:
		return 20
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
	case cInvalidInitial:
		can[1] = true
	case cHex:
		can[pr.hex[0]>>7] = true
	case cTemplate:
		if v, ok := constBit(pr.tmpl, 0); ok {
			can[map[bool]int{false: 0, true: 1}[v]] = true
		} else {
			can = [2]bool{true, true}
		}
	case cSTUN, cUTPSyn:
		can[0] = true
	default: // random content, a DNS transaction ID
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
		l, err := compileFields(c.Template, map[string]bool{}, nfields)
		if err != nil {
			return fmt.Errorf("content template: %w", err)
		}
		for _, f := range l.fields {
			switch f.kind {
			case fConst, fRandom, fTimestamp, fTag:
			case fLength:
				if f.lenOf != lenDatagram {
					return errors.New("content template: a length field must be of datagram")
				}
			default:
				return fmt.Errorf("content template: field kind %s is not available in templates", fieldKindNames[f.kind])
			}
		}
		if l.tagField >= 0 {
			p.needsKey = true
		}
		pr.tmpl = l
		minSize = l.hdrLen
		if pr.size == nil {
			n := int64(l.hdrLen)
			pr.size = &dist{kind: distFixed, lo: n, hi: n}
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
		maxSize := int64(p.lim.wire)
		if pr.size.kind != distMatchNext {
			maxSize = pr.size.hi
		}
		for _, f := range pr.tmpl.fields {
			if f.kind == fLength && uint64(maxSize+f.adjust) > f.mask() {
				return fmt.Errorf("content template: length field %q is too narrow for %d-byte datagrams", f.name, maxSize)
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
			pr.tmpl.writeTemplate(buf[:n], f, now)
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
			lo = pr.tmpl.hdrLen
		}
		if n < lo || n > f.p.lim.wire {
			n = pr.sizeFallback
		}
		return n
	}
	return int(pr.size.sample(f.rng, f.peer.seed))
}

// writeTemplate fills the template's fields into an already random datagram.
func (l *layer) writeTemplate(d []byte, f *flow, now int64) {
	for i := range l.fields {
		fl := &l.fields[i]
		switch fl.kind {
		case fConst:
			putField(d, fl, fl.value)
		case fTimestamp:
			putField(d, fl, f.clk.stamp(fl, now))
		case fLength:
			putField(d, fl, uint64(int64(len(d))+fl.adjust))
		}
	}
	if l.tagField >= 0 {
		writeTag(d, &l.fields[l.tagField], f.k)
	}
}

// matchTemplate reports whether d is a datagram this tagged template rule
// produced: the server's test for a prelude it should drop, not forward.
func (pr *prelude) matchTemplate(d []byte, k *keys) bool {
	l := pr.tmpl
	if len(d) < l.hdrLen {
		return false
	}
	for i := range l.fields {
		fl := &l.fields[i]
		switch fl.kind {
		case fConst:
			if getField(d, fl) != fl.value {
				return false
			}
		case fLength:
			if getField(d, fl) != uint64(int64(len(d))+fl.adjust)&fl.mask() {
				return false
			}
		}
	}
	return l.tagField >= 0 && checkTag(d, &l.fields[l.tagField], k)
}

// injectSamples is how many datagrams checkInjectsRefused draws from each
// prelude and inject: a bit equal in all of them is fixed by the content,
// unless it is random with odds of 2^-63.
const injectSamples = 64

// checkInjectsRefused proves that a framed server never passes a prelude
// or a rule's inject to QUIC (§17.2 item 6). Such datagrams skip framing,
// so the server sees them on its framed path, and one its parse accepts
// would reach QUIC as junk, which a QUIC stack may answer with Version
// Negotiation. Only glamour's server parses an engine-class framing, so the
// check covers those. The parse refuses a datagram when the framing carries
// a tag, when the datagram is shorter than the framing's header, or when
// a bit the content fixes contradicts a const bit of the wire header or
// leaves its message field at a value no message has. A content kind's
// fixed bits come from drawing it injectSamples times, with the flow's
// randomness, per-flow draws and clock all varied, so set edits, templates
// and every kind's own structure count without a table of their layouts.
func (p *Program) checkInjectsRefused() error {
	if len(p.layers) == 0 || p.class != Engine || p.wireTagged() {
		return nil
	}
	w := p.wire()
	type inj struct {
		pr   *prelude
		what string
	}
	var all []inj
	for i, pr := range p.preludes {
		all = append(all, inj{pr, fmt.Sprintf("prelude[%d]", i)})
	}
	for _, pr := range p.ruleInjects {
		all = append(all, inj{pr, "a rule's inject"})
	}
	if len(all) == 0 {
		return nil
	}
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	f, err := p.newFlow(Env{Key: key[:], Role: RoleClient}, clock{}, false)
	if err != nil {
		return err
	}
	buf := make([]byte, capWire)
	ones, zeros := make([]byte, w.hdrLen), make([]byte, w.hdrLen)
	for _, in := range all {
		if in.pr.maxSize(p.lim.wire) < w.hdrLen {
			continue // too short for the header, so never parsed
		}
		for i := range ones {
			ones[i], zeros[i] = 0xff, 0xff
		}
		long := 0
		for i := range injectSamples {
			var seed [32]byte
			seed[0], seed[1] = byte(i), 0xa5
			f.rng.c.Seed(seed)
			p.initPeer(&f.peer, f.rng)
			now := int64(i) * 104729 * 1e9 * 3607 // hours to years apart
			n := in.pr.generate(buf, f, nil, now)
			if n < w.hdrLen {
				continue
			}
			long++
			for j := range ones {
				ones[j] &= buf[j]
				zeros[j] &^= buf[j]
			}
		}
		if long == 0 || !refuses(p, w, ones, zeros) {
			return fmt.Errorf("%s: the server can't tell this %s content from framed data, so it would pass it to QUIC; give the framing a tag field, or a const header field this content contradicts", in.what, contentNames[in.pr.content])
		}
	}
	return nil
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
	if w.msgField >= 0 {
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
