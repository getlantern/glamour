package glamour

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Rule caps (§5).
const (
	capRules       = 16
	capRuleSteps   = 32
	capRuleDepth   = 4
	capRuleOutputs = 8
	capPlanItems   = capPreludePerTrigger + capRuleOutputs
	levelRules     = 2
	// levelInitialRules adds the quic.initial unit and its actions.
	levelInitialRules = 3
	// levelEngineRules adds quic.initial's engine forms: insert ack and
	// crypto, and tamper, which the server's normalizer undoes.
	levelEngineRules = 4
	// levelLowDecoys lets decoy CRYPTO offsets fall below 8192, with a
	// keyed tag only a server from this level checks (§17.5).
	levelLowDecoys = 5
	// levelFormatTail adds the template elements of §17.3's format
	// language: masked consts, hex and choice fields, varint lengths, a
	// length of the rest, and random runs past 8 bytes.
	levelFormatTail = 6
	// levelFramingTail lets the outermost framing header use them too,
	// which the server parses (§17.3).
	levelFramingTail = 7
	// levelDNS adds the dns.query unit, a client's own DNS queries
	// reshaped (§17.6).
	levelDNS = 8
	// levelTLS adds the tls.client_hello unit: a TLS-over-TCP ClientHello
	// split into records and TCP writes, on a stream (§17.6).
	levelTLS = 9
	// levelStream adds the stream section: a TCP stream's whole wire image,
	// framed by WrapStream (§18).
	levelStream = 10
)

const (
	sInject = iota
	sDuplicate
	sDrop
	sDelay
	sChoose
	sSplit
	sReorder
	sInsert
	sPad
	sEncode
	sTamper
	sSegment
)

var stepNames = [...]string{"inject", "duplicate", "drop", "delay", "choose", "split", "reorder", "insert", "pad", "encode", "tamper", "segment"}

// Positions an insert step puts frames at.
const (
	atRandom = iota
	atStart
	atEnd
	atBeforeCrypto // before the first CRYPTO frame, or at the end without one
	atAfterCrypto  // after the last CRYPTO frame, or at the end without one
)

// What an insert step adds.
const (
	framePing = iota
	frameACK
	frameCrypto
)

// Tamper operations.
const (
	opSet = iota
	opOr
	opXor
)

// step is one compiled action. A duplicate or choose ends its list and
// carries the lists that follow it in branches.
type step struct {
	kind     uint8
	inj      *prelude
	after    bool // inject after the unit
	delay    *dist
	branches [][]step
	weights  []int64
	wsum     int64

	// quic.initial steps.
	count   *dist // split: pieces; insert: frames; pad: lead; encode: width
	between *dist // pad
	sni     bool  // split at tls.sni.middle
	all     bool  // reorder every frame, not only CRYPTO; encode the length, not the offset
	order   uint8 // reorder; tamper: the op
	frame   uint8 // insert: framePing, frameACK or frameCrypto
	ranges  *dist // insert ack: extra ACK ranges; count is Largest Acknowledged
	decoy   *decoyCfg
	at      uint8 // insert

	dns *dnsStep // a dns.query step
	tls *tlsStep // a tls.client_hello step
}

type rule struct {
	// The trigger: a unit with predicates, or a timer.
	index         int  // position in the spec's rules
	initial       bool // the unit is quic.initial, not quic.datagram
	dns           bool // the unit is dns.query
	tls           bool // the unit is tls.client_hello
	carries       bool // carries: client_hello
	engine        bool // quic.initial: the tree may fake an ACK, add a decoy or tamper
	engineLevel   bool // quic.initial: the tree uses levelEngineRules vocabulary
	lowDecoys     bool // quic.initial: a decoy's offset may fall below 8192
	timer         bool
	periodic      *dist
	whileActiveNS int64
	flowStart     bool
	clientHello   bool
	every         *dist
	idle          *dist
	nth           Span // zero: any position
	p             *dist

	do []step

	// Worst cases over every path through the tree.
	maxInjected int
	maxBlockMS  int64
	growth      int // quic.initial: the bytes the tree adds, capInitialGrowth when it has fillers; dns.query: besides copies of the name
	nameCopies  int // dns.query: spelled-out copies of the name the tree may add
}

// ruleState is a rule's per-flow trigger state.
type ruleState struct {
	threshold int64 // every_packets: units until it matches; after_idle_ms: idle ns
	next      int64 // periodic_ms: next deadline
}

func (p *Program) compileRules(rs []RuleSpec, nfields *int, nextID func() int) error {
	if len(rs) == 0 {
		return nil
	}
	if len(rs) > capRules {
		return fmt.Errorf("rules: %d rules, over the cap of %d", len(rs), capRules)
	}
	p.level = max(p.level, levelRules)
	for i := range rs {
		r, err := p.compileRule(&rs[i], nfields, nextID)
		if err != nil {
			if sp := p.spans[i]; sp != "" {
				// Paths count steps after expansion; say where they came from.
				return fmt.Errorf("rules[%d]: %w (after expanding defs: %s)", i, err, sp)
			}
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		r.index = i
		if r.dns {
			p.level = max(p.level, levelDNS)
			p.dnsRules = append(p.dnsRules, r)
			continue
		}
		if r.tls {
			p.level = max(p.level, levelTLS)
			p.tlsRules = append(p.tlsRules, r)
			continue
		}
		if r.initial {
			p.level = max(p.level, levelInitialRules)
			if r.engineLevel {
				p.level = max(p.level, levelEngineRules)
			}
			if r.lowDecoys {
				p.level = max(p.level, levelLowDecoys)
			}
			p.engineRules = p.engineRules || r.engine
			p.initRules = append(p.initRules, r)
			p.initRuleGrowth = max(p.initRuleGrowth, r.growth)
			continue
		}
		p.rules = append(p.rules, r)
	}
	// §5 allows 200 ms of blocking per write. One unit is one write, and at
	// most one rule fires on it, so a write blocks for the preludes' gaps
	// plus the costliest rule's. A tick fires every due timer, periodic
	// preludes and timer rules alike, and holds the write lock while it
	// sleeps, so a write can first wait out ticks. Consecutive ticks fire
	// each timer at most once between them, since min_periodic_ms is above
	// the gap cap, so the budget is the worst write plus every timer. It is
	// conservative: treeBound counts a gap after a tree's last datagram,
	// which nothing waits for.
	var write, tick, worst int64
	for _, pr := range p.preludes {
		if pr.gap == nil {
			continue
		}
		if pr.trig == tPeriodic {
			tick += pr.count.hi * pr.gap.hi
		} else {
			write += pr.count.hi * pr.gap.hi
		}
	}
	for _, r := range p.rules {
		if r.timer {
			tick += r.maxBlockMS
		} else {
			worst = max(worst, r.maxBlockMS)
		}
	}
	write += worst
	if write+tick > int64(p.lim.gapMS) {
		return fmt.Errorf("rules: a write can block %d ms on its own gaps and delays and %d ms waiting out a timer tick, over the %d ms cap", write, tick, p.lim.gapMS)
	}
	for _, l := range [][]*rule{p.rules, p.initRules, p.dnsRules, p.tlsRules} {
		for i, r := range l {
			if r.timer || !r.always() {
				continue
			}
			for j := i + 1; j < len(l); j++ {
				if !l[j].timer {
					p.notes = append(p.notes, fmt.Sprintf("rules[%d] never fires: rules[%d] matches every %s first", l[j].index, r.index, r.unitName()))
				}
			}
			break
		}
	}
	return nil
}

func (r *rule) unitName() string {
	if r.dns {
		return "dns.query"
	}
	if r.tls {
		return "tls.client_hello"
	}
	if r.initial {
		return "quic.initial"
	}
	return "quic.datagram"
}

// checkInitialRules runs once framing and initial are compiled: rules on
// quic.initial take neither (§17.2 items 2 and 6).
func (p *Program) checkInitialRules() error {
	switch {
	case len(p.initRules) == 0:
		return nil
	case p.init != nil:
		return errors.New("rules: a spec can't have both initial and a quic.initial rule, so an Initial is never rewritten twice")
	case p.HasFraming():
		return errors.New("rules: quic.initial rules can't be combined with framing stages, which hide the Initial from the censor anyway")
	}
	return nil
}

// always reports whether the rule fires on every unit.
func (r *rule) always() bool {
	return !r.flowStart && !r.clientHello && !r.carries && r.every == nil && r.idle == nil && r.nth == (Span{}) &&
		(r.p == nil || r.p.lo >= 100)
}

func (p *Program) compileRule(rs *RuleSpec, nfields *int, nextID func() int) (*rule, error) {
	r := &rule{}
	on := &rs.On
	var err error
	switch {
	case on.Unit != "" && on.PeriodicMS != nil:
		return nil, errors.New("on: give a unit or periodic_ms, not both")
	case on.PeriodicMS != nil:
		r.timer = true
		if on.Dir != "" || on.Where != nil {
			return nil, errors.New("on: periodic_ms carries no unit, so it takes no dir or where")
		}
		if r.periodic, err = compileDist(on.PeriodicMS, "on.periodic_ms", nextID(), false); err != nil {
			return nil, err
		}
		if r.periodic.lo < int64(p.lim.minPeriodicMS) || r.periodic.hi > maxTriggerMS {
			return nil, fmt.Errorf("on.periodic_ms: must be %d–%d", p.lim.minPeriodicMS, maxTriggerMS)
		}
		if on.WhileActiveMS <= 0 || on.WhileActiveMS > capWhileActiveMS {
			return nil, fmt.Errorf("on: periodic_ms needs while_active_ms in 1–%d, so an idle tunnel goes quiet", capWhileActiveMS)
		}
		r.whileActiveNS = int64(on.WhileActiveMS) * 1e6
	case on.Unit == "quic.datagram" || on.Unit == "quic.initial":
		r.initial = on.Unit == "quic.initial"
		if on.WhileActiveMS != 0 {
			return nil, errors.New("on: while_active_ms only applies to periodic_ms")
		}
		switch on.Dir {
		case "out":
		case "in":
			return nil, errors.New("on.dir: in is reserved; rules act on outbound units only")
		case "":
			return nil, errors.New("on.dir: missing (out)")
		default:
			return nil, fmt.Errorf("on.dir: unknown direction %q", on.Dir)
		}
		if err := p.compileWhere(r, on.Where, nextID); err != nil {
			return nil, err
		}
	case on.Unit == "dns.query":
		r.dns = true
		if on.WhileActiveMS != 0 || on.Where != nil {
			return nil, errors.New("on: dns.query takes dir and p only")
		}
		if on.Dir != "out" {
			return nil, errors.New("on.dir: dns.query is out")
		}
	case on.Unit == "tls.client_hello":
		r.tls = true
		if on.WhileActiveMS != 0 || on.Where != nil {
			return nil, errors.New("on: tls.client_hello takes dir and p only")
		}
		if on.Dir != "out" {
			return nil, errors.New("on.dir: tls.client_hello is out")
		}
	case on.Unit == "":
		return nil, errors.New("on: needs a unit or periodic_ms")
	default:
		return nil, fmt.Errorf("on.unit: unknown unit %q (this build knows quic.datagram, quic.initial, dns.query and tls.client_hello)", on.Unit)
	}
	if on.P != nil {
		if r.p, err = compileDist(on.P, "on.p", nextID(), false); err != nil {
			return nil, err
		}
		if r.p.lo < 0 || r.p.hi > 100 {
			return nil, errors.New("on.p: a percentage, 0–100")
		}
	}
	if rs.Do == nil {
		return nil, errors.New("do: missing")
	}
	c := treeCompiler{p: p, nfields: nfields, nextID: nextID, timer: r.timer, initial: r.initial, dns: r.dns, tls: r.tls}
	if r.do, err = c.list(rs.Do, "do", 1, !r.timer); err != nil {
		return nil, err
	}
	if c.steps > capRuleSteps {
		return nil, fmt.Errorf("do: %d steps, over the cap of %d", c.steps, capRuleSteps)
	}
	if r.tls {
		if err := tlsCheckPaths(r.do, false, false); err != nil {
			return nil, err
		}
		r.maxBlockMS = tlsBound(r.do)
		if r.maxBlockMS > int64(p.lim.gapMS) {
			return nil, fmt.Errorf("do: the ClientHello's writes can wait %d ms between them, over the %d ms cap", r.maxBlockMS, p.lim.gapMS)
		}
		return r, nil
	}
	if r.dns {
		g := dnsBound(r.do)
		if g.growth > capDNSGrowth {
			return nil, fmt.Errorf("do: a rewrite may add %d bytes besides copies of the name, over the cap of %d", g.growth, capDNSGrowth)
		}
		if g.copies > capDNSNameCopies {
			return nil, fmt.Errorf("do: up to %d spelled-out copies of the name, over the cap of %d", g.copies, capDNSNameCopies)
		}
		r.growth, r.nameCopies = g.growth, g.copies
		return r, nil
	}
	if r.initial {
		g := initialBound(r.do)
		if g.growth > capInitialGrowth {
			return nil, fmt.Errorf("do: a rewrite may add %d bytes, over the cap of %d that can be reserved from the Initial (§3.4)", g.growth, capInitialGrowth)
		}
		if g.pings > capInitialPings {
			return nil, fmt.Errorf("do: up to %d PINGs, over the cap of %d", g.pings, capInitialPings)
		}
		if g.acks > 1 {
			return nil, fmt.Errorf("do: up to %d fake ACKs, over the cap of 1", g.acks)
		}
		if g.decoys > capInitialDecoys {
			return nil, fmt.Errorf("do: up to %d decoys, over the cap of %d", g.decoys, capInitialDecoys)
		}
		r.engine, r.engineLevel, r.lowDecoys = g.engine, g.engine || g.crypto, g.low
		r.growth = g.growth
		if g.filler {
			// pad and encode take whatever of the reserve the other steps
			// leave, as initial's padding and widths do.
			r.growth = capInitialGrowth
		}
		return r, nil
	}
	b := treeBound(r.do, !r.timer)
	r.maxInjected, r.maxBlockMS = b.injected, b.blockMS
	if b.units > capRuleOutputs {
		return nil, fmt.Errorf("do: up to %d units out, over the cap of %d", b.units, capRuleOutputs)
	}
	if b.injected > p.lim.perTrigger {
		return nil, fmt.Errorf("do: up to %d injected units, over the cap of %d", b.injected, p.lim.perTrigger)
	}
	if b.blockMS > int64(p.lim.gapMS) {
		return nil, fmt.Errorf("do: gaps and delays can block for %d ms, over the %d ms cap", b.blockMS, p.lim.gapMS)
	}
	return r, nil
}

func (p *Program) compileWhere(r *rule, w *WhereSpec, nextID func() int) error {
	if w == nil {
		return nil
	}
	if r.initial {
		if w.FlowStart || w.ClientHello || w.EveryPackets != nil || w.AfterIdleMS != nil {
			return errors.New("on.where: quic.initial takes carries and nth; flow_start, client_hello, every_packets and after_idle_ms are quic.datagram predicates")
		}
		switch w.Carries {
		case "":
		case "client_hello":
			r.carries = true
		default:
			return fmt.Errorf("on.where.carries: unknown value %q (client_hello)", w.Carries)
		}
	} else if w.Carries != "" {
		return errors.New("on.where.carries: applies to quic.initial; on quic.datagram, use client_hello")
	}
	var err error
	r.flowStart, r.clientHello = w.FlowStart, w.ClientHello
	if w.EveryPackets != nil {
		if r.every, err = compileDist(w.EveryPackets, "on.where.every_packets", nextID(), false); err != nil {
			return err
		}
		if r.every.lo < 1 || r.every.hi > maxEveryPackets {
			return fmt.Errorf("on.where.every_packets: must be 1–%d", maxEveryPackets)
		}
	}
	if w.AfterIdleMS != nil {
		if r.idle, err = compileDist(w.AfterIdleMS, "on.where.after_idle_ms", nextID(), false); err != nil {
			return err
		}
		if r.idle.lo < 1 || r.idle.hi > maxTriggerMS {
			return fmt.Errorf("on.where.after_idle_ms: must be 1–%d", maxTriggerMS)
		}
	}
	if w.Nth != nil {
		if w.Nth[0] < 1 || w.Nth[1] < w.Nth[0] || w.Nth[1] > maxEveryPackets {
			return fmt.Errorf("on.where.nth: must be 1–%d, lo first", maxEveryPackets)
		}
		r.nth = *w.Nth
	}
	return nil
}

type treeCompiler struct {
	p       *Program
	nfields *int
	nextID  func() int
	timer   bool
	initial bool
	dns     bool
	tls     bool
	steps   int
}

// list compiles one step list. real says whether the list's unit is one
// QUIC wrote, which only a created unit's list may delay.
func (c *treeCompiler) list(ss []StepSpec, path string, depth int, real bool) ([]step, error) {
	if depth > capRuleDepth {
		return nil, fmt.Errorf("%s: nested deeper than the cap of %d", path, capRuleDepth)
	}
	out := make([]step, 0, len(ss))
	for i := range ss {
		at := fmt.Sprintf("%s[%d]", path, i)
		c.steps++
		if c.steps > capRuleSteps {
			return nil, fmt.Errorf("%s: over the cap of %d steps", at, capRuleSteps)
		}
		st, err := c.step(&ss[i], at, depth, real)
		if err != nil {
			return nil, err
		}
		if (st.kind == sDuplicate || st.kind == sChoose || st.kind == sDrop) && i != len(ss)-1 {
			return nil, fmt.Errorf("%s: %s must end its list", at, stepNames[st.kind])
		}
		out = append(out, st)
	}
	if minUnits(out) == 0 {
		for i := range out {
			if out[i].kind == sInject && out[i].inj.size != nil && out[i].inj.size.kind == distMatchNext {
				return nil, fmt.Errorf("%s[%d].inject: size match_next needs a unit after it, and the list may drop every unit", path, i)
			}
		}
	}
	return out, nil
}

// minUnits is the fewest units a list carrying one can send.
func minUnits(l []step) int {
	n := 1
	for i := range l {
		switch st := &l[i]; st.kind {
		case sDrop:
			n = 0
		case sDuplicate:
			n = 0
			for j := 0; j < 2; j++ {
				if len(st.branches) == 0 {
					n++
				} else {
					n += minUnits(st.branches[min(j, len(st.branches)-1)])
				}
			}
		case sChoose:
			n = capRuleOutputs
			for _, br := range st.branches {
				n = min(n, minUnits(br))
			}
		}
	}
	return n
}

func (c *treeCompiler) step(s *StepSpec, at string, depth int, real bool) (step, error) {
	var st step
	n := 0
	field := s.Split != nil || s.Reorder != nil || s.Insert != nil || s.Pad != nil || s.Encode != nil || s.Tamper != nil || s.Segment != nil
	for _, set := range []bool{s.Inject != nil, s.Duplicate != nil, s.Drop != nil, s.Delay != nil, s.Choose != nil,
		s.Split != nil, s.Reorder != nil, s.Insert != nil, s.Pad != nil, s.Encode != nil, s.Tamper != nil, s.Segment != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return st, fmt.Errorf("%s: a step has exactly one action (%s)", at, strings.Join(stepNames[:], ", "))
	}
	if s.Branches != nil && s.Duplicate == nil {
		return st, fmt.Errorf("%s: only duplicate takes branches", at)
	}
	switch {
	case c.tls && field:
		return c.tlsStep(s, at)
	case c.tls && s.Choose == nil:
		return st, fmt.Errorf("%s: %w", at, errTLSUnit)
	case s.Segment != nil:
		return st, fmt.Errorf("%s: segment acts on tls.client_hello", at)
	case c.dns && field:
		return c.dnsStep(s, at)
	case c.dns && s.Choose == nil:
		return st, fmt.Errorf("%s: %w", at, errDNSUnit)
	case c.initial && !field && s.Choose == nil:
		return st, fmt.Errorf("%s: quic.initial takes split, reorder, insert, pad, encode, tamper and choose; send datagrams with a quic.datagram rule, which sees the rewritten Initial", at)
	case !c.initial && field:
		return st, fmt.Errorf("%s: split, reorder, insert, pad, encode and tamper act on quic.initial", at)
	}
	var err error
	switch {
	case field && !c.dns:
		return c.fieldStep(s, at)
	case s.Inject != nil:
		st.kind = sInject
		in := s.Inject
		switch in.At {
		case "", "before":
		case "after":
			st.after = true
		default:
			return st, fmt.Errorf("%s.inject.at: before or after, not %q", at, in.At)
		}
		pr := &prelude{trig: tRule}
		r := PreludeRule{Count: in.Count, GapMS: in.GapMS, Size: in.Size, SizeFallback: in.SizeFallback, Content: in.Content, Set: in.Set}
		if err := c.p.compileInjection(pr, &r, c.nfields, c.nextID); err != nil {
			return st, fmt.Errorf("%s.inject: %w", at, err)
		}
		if pr.size != nil && pr.size.kind == distMatchNext && (st.after || c.timer) {
			return st, fmt.Errorf("%s.inject: size match_next needs a unit after it", at)
		}
		if pr.tagged() {
			c.p.needsKey = true
		}
		st.inj = pr
		c.p.ruleInjects = append(c.p.ruleInjects, pr)
	case s.Duplicate != nil:
		if c.timer {
			return st, fmt.Errorf("%s: duplicate needs a unit, and periodic_ms carries none", at)
		}
		st.kind = sDuplicate
		if len(s.Branches) > 2 {
			return st, fmt.Errorf("%s.branches: duplicate has 2 outputs, so at most 2 lists", at)
		}
		for j, b := range s.Branches {
			// A copy's list holds the real packet if every output before it
			// may drop its unit: then the copy may be the only one sent.
			bReal := real && (j == 0 || minUnits(st.branches[0]) == 0)
			if b == nil {
				b = []StepSpec{}
			}
			l, err := c.list(b, fmt.Sprintf("%s.branches[%d]", at, j), depth+1, bReal)
			if err != nil {
				return st, err
			}
			st.branches = append(st.branches, l)
		}
	case s.Drop != nil:
		if c.timer {
			return st, fmt.Errorf("%s: drop needs a unit, and periodic_ms carries none", at)
		}
		st.kind = sDrop
	case s.Delay != nil:
		if c.timer || real {
			return st, fmt.Errorf("%s: delay holds only units a rule created, never one QUIC wrote", at)
		}
		st.kind = sDelay
		if st.delay, err = compileDist(s.Delay.MS, at+".delay.ms", c.nextID(), false); err != nil {
			return st, err
		}
		if st.delay.lo < 0 || st.delay.hi > int64(c.p.lim.gapMS) {
			return st, fmt.Errorf("%s.delay.ms: must be 0–%d", at, c.p.lim.gapMS)
		}
	case s.Choose != nil:
		st.kind = sChoose
		if len(s.Choose) < 2 || len(s.Choose) > capRuleOutputs {
			return st, fmt.Errorf("%s.choose: needs 2–%d choices", at, capRuleOutputs)
		}
		for j := range s.Choose {
			ch := &s.Choose[j]
			if ch.Weight < 1 || ch.Weight > 1000 {
				return st, fmt.Errorf("%s.choose[%d].weight: must be 1–1000", at, j)
			}
			if ch.Do == nil {
				return st, fmt.Errorf("%s.choose[%d].do: missing", at, j)
			}
			l, err := c.list(ch.Do, fmt.Sprintf("%s.choose[%d].do", at, j), depth+1, real)
			if err != nil {
				return st, err
			}
			st.branches = append(st.branches, l)
			st.weights = append(st.weights, ch.Weight)
			st.wsum += ch.Weight
		}
	}
	return st, nil
}

// bound is a tree's worst case: units out (the unit and its copies),
// injected units, and blocking time.
type bound struct {
	units, injected int
	blockMS         int64
}

// treeBound bounds one list. unit says whether the list carries a unit.
func treeBound(l []step, unit bool) bound {
	b := bound{}
	if unit {
		b.units = 1
	}
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sInject:
			b.injected += int(st.inj.count.hi)
			if st.inj.gap != nil {
				b.blockMS += st.inj.count.hi * st.inj.gap.hi
			}
		case sDelay:
			b.blockMS += st.delay.hi
		case sDrop:
			b.units = 0
		case sDuplicate:
			b.units = 0
			for j := 0; j < 2; j++ {
				o := bound{units: 1}
				if len(st.branches) > 0 {
					o = treeBound(st.branches[min(j, len(st.branches)-1)], true)
				}
				b.units += o.units
				b.injected += o.injected
				b.blockMS += o.blockMS
			}
		case sChoose:
			worst := bound{}
			for _, br := range st.branches {
				o := treeBound(br, unit)
				worst.units = max(worst.units, o.units)
				worst.injected = max(worst.injected, o.injected)
				worst.blockMS = max(worst.blockMS, o.blockMS)
			}
			b.units = worst.units
			b.injected += worst.injected
			b.blockMS += worst.blockMS
		}
	}
	return b
}

// planItem is one datagram a tree sends after a hold: an injected unit of
// a drawn size, or the unit itself.
type planItem struct {
	inj  *prelude
	size int
	copy bool          // a copy a duplicate made, not the unit QUIC wrote
	gap  time.Duration // an injected unit's gap, which holds what follows it
	hold time.Duration
}

// plan is a tree drawn in full before anything is sent (§17.2 item 3).
type plan struct {
	items    [capPlanItems]planItem
	n        int
	hold     time.Duration // carried to the next item
	injected int
	copies   int
	bytes    int
}

func (pl *plan) add(it planItem) {
	it.hold += pl.hold
	pl.hold = it.gap
	if pl.n < len(pl.items) {
		pl.items[pl.n] = it
		pl.n++
	}
}

// draw walks a list in tree order, drawing every value, and appends what
// it sends: injected units before the unit, the unit (or what a branching
// step made of it), then injected units after it. hasUnit is false for a
// timer tree, and isCopy says whether the list's unit is a duplicate's copy.
func (f *flow) draw(pl *plan, l []step, unit []byte, hasUnit, isCopy bool) {
	var hold time.Duration
	var afterBuf [capPreludePerTrigger]planItem
	after := afterBuf[:0]
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sInject:
			pr := st.inj
			n := pr.count.sample(f.rng, f.peer.seed)
			for j := int64(0); j < n; j++ {
				it := planItem{inj: pr}
				if pr.sized() {
					it.size = pr.drawSize(f, unit)
					pl.bytes += it.size
				} else {
					pl.bytes += pr.maxSize(f.p.lim.wire)
				}
				if pr.gap != nil {
					it.gap = time.Duration(pr.gap.sample(f.rng, f.peer.seed)) * time.Millisecond
				}
				pl.injected++
				if st.after {
					if len(after) < cap(after) {
						after = append(after, it)
					}
				} else {
					pl.add(it)
				}
			}
		case sDelay:
			hold += time.Duration(st.delay.sample(f.rng, f.peer.seed)) * time.Millisecond
		case sDrop:
			hasUnit = false
		case sDuplicate:
			pl.hold += hold
			for j := 0; j < 2; j++ {
				var br []step
				if len(st.branches) > 0 {
					br = st.branches[min(j, len(st.branches)-1)]
				}
				f.draw(pl, br, unit, true, isCopy || j == 1)
			}
			hold, hasUnit = 0, false
		case sChoose:
			v := int64(f.rng.Uint64() % uint64(st.wsum))
			k := 0
			for ; k < len(st.weights)-1 && v >= st.weights[k]; k++ {
				v -= st.weights[k]
			}
			pl.hold += hold
			f.draw(pl, st.branches[k], unit, hasUnit, isCopy)
			hold, hasUnit = 0, false
		}
	}
	if hasUnit {
		pl.hold += hold
		pl.add(planItem{copy: isCopy})
	}
	for _, it := range after {
		pl.add(it)
	}
}

// matchRule returns the rule that fires on a datagram QUIC wrote, or nil.
// Every rule's trigger state advances on every unit, as a prelude's does,
// so a rule's every_packets counts units whether or not an earlier rule
// took them.
func (f *flow) matchRule(pkt []byte, first bool, idleNS int64) *rule {
	f.units++
	var hit [capRules]bool
	for i, r := range f.p.rules {
		if r.timer {
			st := &f.rst[i]
			if st.next == 0 || st.next < f.lastActive-r.whileActiveNS {
				st.next = f.lastActive + r.periodic.sample(f.rng, f.peer.seed)*1e6
			}
			continue
		}
		hit[i] = f.predicates(r, &f.rst[i], pkt, first, idleNS)
	}
	for i, r := range f.p.rules {
		if !hit[i] {
			continue
		}
		if r.p == nil || int64(f.rng.Uint64()%100) < r.p.sample(f.rng, f.peer.seed) {
			return r
		}
	}
	return nil
}

func (f *flow) predicates(r *rule, st *ruleState, pkt []byte, first bool, idleNS int64) bool {
	ok := true
	if r.every != nil {
		if st.threshold <= 0 {
			st.threshold = r.every.sample(f.rng, f.peer.seed)
		}
		st.threshold--
		if st.threshold > 0 {
			ok = false
		}
	}
	if r.idle != nil {
		// next holds the idle threshold: only timer rules use it as a
		// deadline, and they have no predicates.
		if st.next == 0 {
			st.next = r.idle.sample(f.rng, f.peer.seed) * 1e6
		}
		if !first && idleNS >= st.next {
			st.next = 0
		} else {
			ok = false
		}
	}
	if r.flowStart && !first {
		ok = false
	}
	if r.clientHello && !mayCarryClientHello(pkt) {
		ok = false
	}
	if r.nth != (Span{}) && (int64(f.units) < r.nth[0] || int64(f.units) > r.nth[1]) {
		ok = false
	}
	return ok
}

// runRule applies a rule to a unit, or to nothing for a timer tree: it
// draws the whole tree, then sends it if the flow's budget holds every unit
// it creates. Otherwise the unit goes out alone.
func (f *flow) runRule(out *Batch, r *rule, pkt []byte, hasUnit bool, now int64) (opened bool, err error) {
	pl := &f.plan
	*pl = plan{}
	f.draw(pl, r.do, pkt, hasUnit, false)
	for i := 0; i < pl.n; i++ {
		if pl.items[i].copy {
			pl.copies++
		}
	}
	pl.bytes += pl.copies * f.copyBound(pkt)
	if f.injected+pl.injected+pl.copies > f.p.lim.perFlow || f.injBytes+pl.bytes > f.p.lim.bytesPerFlow {
		if !hasUnit {
			return false, nil
		}
		return f.encodeData(out, pkt, &f.peer, f.rng, now, &f.sc)
	}
	f.injected += pl.copies
	for i := 0; i < pl.n; i++ {
		it := &pl.items[i]
		out.pending += it.hold
		if it.inj == nil {
			n0 := len(out.d)
			o, err := f.encodeData(out, pkt, &f.peer, f.rng, now, &f.sc)
			opened = opened || o
			if err != nil {
				return opened, err
			}
			// A copy is charged what it put on the wire: framing may
			// pad it or cut it into fragments.
			if it.copy {
				// Handshake messages go out with the first unit sent,
				// whichever it is; they belong to the flow, not the copy.
				// encodeData pushes all of them, then the data, when it
				// reports opened.
				if o {
					n0 += len(f.p.hsInit)
				}
				for _, d := range out.d[n0:] {
					f.injBytes += len(d.B)
				}
			}
			continue
		}
		b := out.buf()
		n := it.inj.build(b, f, it.size, now)
		if n == 0 {
			continue
		}
		f.injected++
		f.injBytes += n
		out.push(b[:n])
	}
	return opened, nil
}

// copyBound is the most wire bytes one framed copy of pkt can take:
// padding raises a datagram to at most the wire cap, and fragmenting cuts
// it into at most the fragment cap of them.
func (f *flow) copyBound(pkt []byte) int {
	p := f.p
	switch {
	case len(p.layers) == 0:
		return len(pkt)
	case p.frag != nil:
		return p.lim.fragments * p.lim.wire
	}
	return p.lim.wire
}

// trigger describes when a rule fires, for Explain.
func (r *rule) trigger() string {
	var parts []string
	if r.timer {
		parts = append(parts, fmt.Sprintf("every %s ms while active %d ms", distString(r.periodic), r.whileActiveNS/1e6))
	} else {
		parts = append(parts, "on "+r.unitName()+" out")
		if r.carries {
			parts = append(parts, "carries client_hello")
		}
		if r.flowStart {
			parts = append(parts, "flow_start")
		}
		if r.clientHello {
			parts = append(parts, "client_hello")
		}
		if r.every != nil {
			parts = append(parts, "every "+distString(r.every)+" packets")
		}
		if r.idle != nil {
			parts = append(parts, "after "+distString(r.idle)+" ms idle")
		}
		if r.nth != (Span{}) {
			parts = append(parts, fmt.Sprintf("nth %d–%d", r.nth[0], r.nth[1]))
		}
	}
	if r.p != nil {
		parts = append(parts, "p "+distString(r.p)+"%")
	}
	return strings.Join(parts, ", ")
}

func stepsString(l []step) string {
	var parts []string
	for i := range l {
		st := &l[i]
		s := stepNames[st.kind]
		if st.dns != nil {
			parts = append(parts, dnsStepString(st.dns))
			continue
		}
		if st.tls != nil {
			parts = append(parts, tlsStepString(st))
			continue
		}
		if st.kind >= sSplit {
			parts = append(parts, initialStepString(st))
			continue
		}
		switch st.kind {
		case sInject:
			where := "before"
			if st.after {
				where = "after"
			}
			s += fmt.Sprintf(" %s × %s %s", distString(st.inj.count), contentNames[st.inj.content], where)
		case sDelay:
			s += " " + distString(st.delay) + " ms"
		case sDuplicate:
			var bs []string
			for _, br := range st.branches {
				bs = append(bs, "["+stepsString(br)+"]")
			}
			if len(bs) > 0 {
				s += " " + strings.Join(bs, " ")
			}
		case sChoose:
			var bs []string
			for j, br := range st.branches {
				bs = append(bs, fmt.Sprintf("%d: [%s]", st.weights[j], stepsString(br)))
			}
			s += " " + strings.Join(bs, " | ")
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "send unchanged"
	}
	return strings.Join(parts, ", ")
}
