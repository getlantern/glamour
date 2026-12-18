package glamour

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// openersDistinct reports whether every flow_start template differs from
// every other template in some const bit, so the server can tell an opener
// from a non-opener: only openers admit a flow under masquerade.
func (p *Program) openersDistinct() bool {
	for _, a := range p.preludes {
		if a.trig != tFlowStart || a.tmpl == nil {
			continue
		}
		// An opener must not parse as framed data either: the server tries
		// the framing first, so an opener that decoded as data would skip
		// replay admission.
		if len(p.layers) > 0 && !constsDiffer(a.tmpl, p.wire()) {
			return false
		}
		for _, b := range append(p.preludes[:len(p.preludes):len(p.preludes)], p.ruleInjects...) {
			if b.trig == tFlowStart || b.tmpl == nil {
				continue
			}
			if !constsDiffer(a.tmpl, b.tmpl) {
				return false
			}
		}
	}
	return true
}

func constsDiffer(a, b *layer) bool {
	n := min(a.hdrLen, b.hdrLen) * 8
	for pos := 0; pos < n; pos++ {
		va, oka := constBit(a, pos)
		vb, okb := constBit(b, pos)
		if oka && okb && va != vb {
			return true
		}
	}
	return false
}

// wrapsAfterCentury reports whether a timestamp of the given width and unit
// takes at least a century to wrap.
func wrapsAfterCentury(width int, unitNS int64) bool {
	const century = 100 * 365 * 24 * 3600 // seconds
	if width >= 63 {
		return true
	}
	return float64(uint64(1)<<width)*float64(unitNS)/1e9 >= century
}

// Built-in caps (§5). A spec's limits may tighten them, never loosen them.
const (
	capSpecBytes           = 16 << 10
	capFields              = 32
	capStages              = 4
	capPreludeRules        = 8
	capPreludePerTrigger   = 16
	capPreludePerFlow      = 64
	capPreludeBytesPerFlow = 64 << 10
	capGapMS               = 200
	capMinPeriodicMS       = 1000
	capWhileActiveMS       = 60000
	capOverhead            = 32
	capPaddedNoDF          = 1232
	capWire                = 2048
	capFragments           = 8
	capReassemblyServer    = 1 << 20
	capReassemblyClient    = 64 << 10
	defaultPeers           = 4096
	maxPeersLimit          = 65536
	replyRatePerSec        = 10

	maxCounterSlots = 4
	maxRecvSlots    = 4
)

// Class decides how lantern-cloud configures the server for a spec (§2).
type Class uint8

const (
	// ClientOnly specs only inject datagrams; a stock hysteria2 server works.
	ClientOnly Class = iota
	// StockCompatible specs frame datagrams the way sing-quic's native obfs
	// does, so a stock hysteria2 inbound with that obfs undoes them.
	StockCompatible
	// Engine specs need a server running the same spec.
	Engine
)

func (c Class) String() string {
	switch c {
	case ClientOnly:
		return "client_only"
	case StockCompatible:
		return "stock_compatible"
	case Engine:
		return "engine"
	}
	return "unknown"
}

// Outer is what the wire claims to be.
type Outer uint8

const (
	OuterQUIC Outer = iota
	OuterDTLS
	OuterUTP
	OuterOpaque
)

func (o Outer) String() string {
	return [...]string{"quic", "dtls", "utp", "opaque"}[o]
}

// CompileOptions adjusts compilation.
type CompileOptions struct {
	// Strict turns warnings into errors.
	Strict bool
}

// QUICHints are the sing-quic QUICOptions a spec needs (§6).
type QUICHints struct {
	InitialPacketSize       uint16
	DisablePathMTUDiscovery bool
}

// StockObfs describes the sing-quic native obfs a StockCompatible spec
// matches, so a server can use the stock inbound.
type StockObfs struct {
	Type          string // "salamander" or "gecko"
	MinPacketSize int    // gecko only
	MaxPacketSize int    // gecko only
}

// Program is a compiled spec. It is immutable and safe to share across
// flows and goroutines.
type Program struct {
	name      string
	hash      [32]byte
	class     Class
	outer     Outer
	level     int
	overhead  int
	warnings  []string
	notes     []string
	spans     map[int]string // for each rule with a use, where its expanded steps came from
	canonical []byte
	// content is the hash of the canonical JSON without the spec's name.
	content [32]byte
	uses    []string

	kdf, info string
	needsKey  bool

	preludes     []*prelude
	preludeOrder []int // flow_start rules first, then the rest, each in spec order

	rules       []*rule
	ruleInjects []*prelude // every rule's inject steps, for the server to recognise

	frag   *fragCfg // when set, layers[0] is the fragment layer
	layers []*layer // inner → outer; the last is the wire layer
	cipher *cipherCfg

	msgs      []message
	dataMsg   int // index into msgs, or -1 when the spec has no message field
	connID    *connIDCfg
	hsInit    []int // messages the initiator sends before its first data
	hsReply   map[int]int
	adoptOn   int // message index, or -1
	mimic     bool
	ctrSlots  int
	recvSlots int

	init *initialCfg
	// initRules are the rules on quic.initial, kept apart from rules, which
	// see datagrams. initRuleGrowth is the most any of them grows an Initial.
	initRules []*rule
	// dnsRules are the rules on dns.query, which a DNSShaper runs (§17.6).
	dnsRules []*rule
	// tlsRules are the rules on tls.client_hello, which WrapStream runs
	// (§17.6).
	tlsRules []*rule
	// stream is the stream section, which WrapStream frames (§18).
	stream         *streamCfg
	engineRules    bool // a quic.initial rule may fake an ACK, add a decoy or tamper
	initRuleGrowth int

	lim       caps
	transport Transport
	masq      bool
	stock     *StockObfs
}

type caps struct {
	overhead, wire, perTrigger, perFlow, bytesPerFlow, gapMS, minPeriodicMS, fragments int
}

// Field kinds.
const (
	fConst = iota
	fMessage
	fRandom
	fCounter
	fTimestamp
	fEcho
	fEchoDelta
	fConnID
	fLength
	fFragIndex
	fFragCount
	fTag
	fHex
	fChoice
)

const (
	lenPayload = iota
	lenPadding
	lenDatagram
	lenRest // the bytes after the field (a template or the outermost header)
)

// maxChoiceOptions is how many byte strings a choice field may hold.
const maxChoiceOptions = 16

// field is one compiled header field: an op the encoder and decoder walk.
type field struct {
	name   string
	kind   uint8
	bitOff int
	bits   int
	le     bool

	value uint64 // const

	ctrSlot     int
	ctrStart    uint8 // 0 zero, 1 random, 2 fixed
	ctrStartVal uint64
	step        uint64
	perMessage  bool

	unitNS int64
	unix   bool

	of       int // echo, echo_delta: index of the referenced field in the same layer
	recvSlot int // slot this field's received value (or delta) is stored in, or -1

	lenOf  uint8
	adjust int64

	// From levelFormatTail: templates, and the outermost header.
	cmask  uint64   // const: the bits value fixes, or 0 for all
	varint bool     // length: a QUIC variable-length integer
	hex    []byte   // hex
	opts   [][]byte // choice
}

// formatTail is whether a field uses an element of levelFormatTail, which
// only a template or the outermost header takes.
func (f *field) formatTail() bool {
	return f.kind == fHex || f.kind == fChoice || f.cmask != 0 || f.varint || f.lenOf == lenRest && f.kind == fLength || f.kind == fRandom && f.bits > 64
}

// fixedMask is the bits of a const field that hold value.
func (f *field) fixedMask() uint64 {
	if f.cmask != 0 {
		return f.cmask
	}
	return f.mask()
}

func (f *field) byteOff() int  { return f.bitOff / 8 }
func (f *field) aligned() bool { return f.bitOff%8 == 0 && f.bits%8 == 0 }
func (f *field) mask() uint64 {
	if f.bits == 64 {
		return ^uint64(0)
	}
	return 1<<f.bits - 1
}

// layer is a header-bearing stage: a header, a pad stage with its length
// header, or the fragment stage.
type layer struct {
	fields []field
	hdrLen int
	// tail holds a template's fields from its first choice on, whose
	// offsets vary with what the choice draws; tailMin and tailMax bound
	// their length. level is the highest level a field needs.
	tail             []field
	tailMin, tailMax int
	level            int
	pad              *padCfg
	padField         int // index of the length-of-padding field, or -1
	frag             bool
	msgField         int // -1 if none
	tagField         int
	connF            int
	unixTS           int // a unix-epoch timestamp field (s or ms), or -1
}

type padCfg struct {
	size     *dist
	zeroFill bool
	atEnd    bool
}

type fragCfg struct {
	selByte    int
	selMask    byte
	selEq      byte
	count      *dist
	ttlNS      int64
	maxPerPeer int
	maxTotal   int
	idxField   int
	countField int
	msgIDField int
}

const (
	cipherAESCTR = iota
	cipherBlake2bXor
	cipherChaCha20
)

type cipherCfg struct {
	kind         uint8
	ivRanges     [][2]int
	ivPadKey     bool
	blockCounter int
	saltOff      int
	saltLen      int
	nonceRanges  [][2]int
}

type message struct {
	name      string
	value     uint64
	payload   bool
	carryRecv bool
}

type connIDCfg struct {
	plusOne bool // send = recv+1 (uTP); otherwise send = recv
}

// Compile validates s and compiles it. Every check the engine depends on
// happens here, so a Program that compiles is safe to run.
func Compile(s *Spec, o CompileOptions) (*Program, error) {
	if s == nil {
		return nil, errors.New("glamour: nil spec")
	}
	p := &Program{name: s.Name, level: 1, dataMsg: -1, adoptOn: -1}
	if err := p.compileExpanded(s); err != nil {
		if p.name != "" {
			return nil, fmt.Errorf("glamour: spec %q: %w", p.name, err)
		}
		return nil, fmt.Errorf("glamour: %w", err)
	}
	if o.Strict && len(p.warnings) > 0 {
		return nil, fmt.Errorf("glamour: spec %q: %s", p.name, p.warnings[0])
	}
	return p, nil
}

// CompileJSON parses and compiles a spec.
func CompileJSON(specJSON []byte, o CompileOptions) (*Program, error) {
	s, err := Parse(specJSON)
	if err != nil {
		return nil, err
	}
	return Compile(s, o)
}

func (p *Program) compile(s *Spec) error {
	if s.Shaping != 1 {
		return fmt.Errorf("unsupported spec version %d", s.Shaping)
	}
	if err := p.compileLimits(s.Limits); err != nil {
		return err
	}
	if s.Key != nil {
		switch s.Key.KDF {
		case "raw", "sha256-prefix", "hkdf-sha256":
		default:
			return fmt.Errorf("key: unknown kdf %q", s.Key.KDF)
		}
		if s.Key.KDF == "raw" && s.Key.Info != "" {
			return errors.New("key: raw kdf takes no info")
		}
		p.kdf, p.info = s.Key.KDF, s.Key.Info
	}
	nfields := 0
	names := map[string]bool{}

	if len(s.Prelude) > capPreludeRules {
		return fmt.Errorf("prelude: %d rules, over the cap of %d", len(s.Prelude), capPreludeRules)
	}
	distID := 0
	nextID := func() int { distID++; return distID }
	for i := range s.Prelude {
		pr, err := p.compilePrelude(&s.Prelude[i], &nfields, nextID)
		if err != nil {
			return fmt.Errorf("prelude[%d]: %w", i, err)
		}
		p.preludes = append(p.preludes, pr)
	}
	if err := p.checkPreludeBudget(); err != nil {
		return err
	}
	for pass := 0; pass < 2; pass++ {
		for i, pr := range p.preludes {
			if (pr.trig == tFlowStart) == (pass == 0) {
				p.preludeOrder = append(p.preludeOrder, i)
			}
		}
	}

	if err := p.compileRules(s.Rules, &nfields, nextID); err != nil {
		return err
	}

	if s.Framing != nil {
		if err := p.compileFraming(s.Framing, &nfields, names, nextID); err != nil {
			return err
		}
	}
	if err := p.compileInitial(s.Initial, nextID); err != nil {
		return err
	}
	if err := p.checkInitialRules(); err != nil {
		return err
	}
	if s.Stream != nil {
		if err := p.compileStream(s, nextID); err != nil {
			return err
		}
	}
	if nfields > capFields {
		return fmt.Errorf("%d fields, over the cap of %d", nfields, capFields)
	}
	if p.needsKey && s.Key == nil {
		return errors.New("spec uses keyed ops (a cipher, tag, tagged template, decoy below offset 8192 or stream) but declares no key")
	}
	if !p.needsKey && s.Key != nil {
		p.warnings = append(p.warnings, "key is declared but no op uses it")
	}

	if err := p.compileTransport(s.Transport); err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	if err := p.compileOuter(s.Outer); err != nil {
		return err
	}
	p.classify()
	if err := p.checkInjectsRefused(); err != nil {
		return err
	}
	// Masquerade needs every datagram that can open a flow to be tagged and
	// to carry a unix timestamp, so the server can refuse replays (§5.1).
	p.masq = p.class == Engine && p.outer == OuterQUIC && len(p.layers) > 0 && p.wire().tagField >= 0 && p.wire().unixTS >= 0
	// Only a fresh opener prelude may open a flow (packetconn.go), so the
	// spec must send one at every flow start.
	opener := false
	for _, pr := range p.ruleInjects {
		if !pr.tagged() || pr.tmpl.unixTS < 0 {
			p.masq = false
		}
	}
	for _, pr := range p.preludes {
		if !pr.tagged() || pr.tmpl.unixTS < 0 {
			p.masq = false
		}
		// An opener only counts if the per-flow budget always lets it out:
		// openers go first, so one opener's worth of budget is enough.
		if pr.trig == tFlowStart && pr.count.lo >= 1 && p.lim.perFlow >= 1 && pr.maxSize(p.lim.wire) <= p.lim.bytesPerFlow {
			opener = true
		}
	}
	p.masq = p.masq && opener && p.openersDistinct()
	p.warn()

	if s.Expect != nil {
		if s.Expect.Overhead != nil && *s.Expect.Overhead != p.overhead {
			return fmt.Errorf("expect.overhead is %d but the stages add %d bytes", *s.Expect.Overhead, p.overhead)
		}
		if s.Expect.Class != "" && s.Expect.Class != p.class.String() {
			return fmt.Errorf("expect.class is %q but the spec compiles to %q", s.Expect.Class, p.class)
		}
	}

	canon, err := canonicalJSON(s)
	if err != nil {
		return err
	}
	// The canonical JSON is what a client parses, so it meets Parse's cap,
	// however much defs, or spelling every field out, made it outgrow the
	// spec as written.
	if len(canon) > capSpecBytes {
		return fmt.Errorf("the canonical spec is %d bytes, over the %d-byte cap", len(canon), capSpecBytes)
	}
	p.canonical = canon
	p.hash = sha256.Sum256(canon)
	p.content = p.hash
	if s.Name != "" {
		anon := *s
		anon.Name = ""
		c, err := canonicalJSON(&anon)
		if err != nil {
			return err
		}
		p.content = sha256.Sum256(c)
	}
	return nil
}

// compileExpanded expands the spec's defs, then compiles and hashes the
// result, so a spec and its expansion are one program with one hash.
func (p *Program) compileExpanded(s *Spec) error {
	e, spans, err := expandDefs(s)
	if err != nil {
		return err
	}
	p.spans = spans
	if err := p.compile(e); err != nil {
		return err
	}
	p.uses = p.rulesUses(e, len(s.Defs) > 0)
	return nil
}

func (p *Program) compileLimits(l *LimitsSpec) error {
	p.lim = caps{capOverhead, capWire, capPreludePerTrigger, capPreludePerFlow, capPreludeBytesPerFlow, capGapMS, capMinPeriodicMS, capFragments}
	if l == nil {
		return nil
	}
	tighten := func(name string, v *int, dst *int, lower bool) error {
		if v == nil {
			return nil
		}
		if *v < 0 || (!lower && *v > *dst) || (lower && *v < *dst) {
			return fmt.Errorf("limits.%s: %d would loosen the built-in cap of %d", name, *v, *dst)
		}
		*dst = *v
		return nil
	}
	return errors.Join(
		tighten("max_overhead", l.MaxOverhead, &p.lim.overhead, false),
		tighten("max_wire", l.MaxWire, &p.lim.wire, false),
		tighten("max_prelude_per_trigger", l.MaxPreludePerTrigger, &p.lim.perTrigger, false),
		tighten("max_prelude_per_flow", l.MaxPreludePerFlow, &p.lim.perFlow, false),
		tighten("max_prelude_bytes_per_flow", l.MaxPreludeBytesPerFlow, &p.lim.bytesPerFlow, false),
		tighten("max_gap_ms", l.MaxGapMS, &p.lim.gapMS, false),
		tighten("min_periodic_ms", l.MinPeriodicMS, &p.lim.minPeriodicMS, true),
		tighten("max_fragments", l.MaxFragments, &p.lim.fragments, false),
	)
}

func (p *Program) wire() *layer { return p.layers[len(p.layers)-1] }

// compileFields compiles a header field list into a layer.
// compileFields compiles a header's fields, or with tpl an inject template's
// (or a built-in content's layout), which may use the template-only kinds
// and keys and end in a variable tail.
func compileFields(fs []FieldSpec, names map[string]bool, nfields *int, tpl bool) (*layer, error) {
	l := &layer{padField: -1, msgField: -1, tagField: -1, connF: -1, unixTS: -1}
	if len(fs) == 0 {
		return nil, errors.New("header has no fields")
	}
	*nfields += len(fs)
	bit := 0
	tail := false // past a choice
	local := map[string]int{}
	for i, fsp := range fs {
		k, ok := fieldKinds[fsp.Kind]
		if !ok {
			return nil, fmt.Errorf("field %d: unknown kind %q", i, fsp.Kind)
		}
		def := fieldKindByID[k]
		if def.templateOnly && !tpl {
			return nil, fmt.Errorf("field %q: kind %s is only for inject templates", fsp.Name, fsp.Kind)
		}
		if tail && !def.tail {
			return nil, fmt.Errorf("field %q: a %s field can't follow a choice, whose length varies; only hex, choice, random and whole-byte const can", fsp.Name, fsp.Kind)
		}
		l.level = max(l.level, def.level)
		f := field{name: fsp.Name, kind: k, bitOff: bit, le: fsp.LE, of: -1, recvSlot: -1, ctrSlot: -1}
		run := 8 // the longest byte field
		if tpl && def.runBytes > 0 {
			run = def.runBytes
		}
		switch {
		case k == fHex || k == fChoice:
			if fsp.Bytes != 0 || fsp.Bits != 0 {
				return nil, fmt.Errorf("field %q: a %s field's width is its bytes', so it takes no bytes or bits", fsp.Name, fsp.Kind)
			}
			if bit%8 != 0 {
				return nil, fmt.Errorf("field %q: byte field does not start on a byte boundary", fsp.Name)
			}
		case fsp.Bytes != 0 && fsp.Bits != 0:
			return nil, fmt.Errorf("field %q: set bytes or bits, not both", fsp.Name)
		case fsp.Bytes != 0:
			if fsp.Bytes < 1 || fsp.Bytes > run {
				return nil, fmt.Errorf("field %q: bytes must be 1–%d", fsp.Name, run)
			}
			if fsp.Bytes > 8 {
				l.level = max(l.level, levelFormatTail)
			}
			if bit%8 != 0 {
				return nil, fmt.Errorf("field %q: byte field does not start on a byte boundary", fsp.Name)
			}
			f.bits = 8 * fsp.Bytes
		case fsp.Bits != 0:
			if fsp.Bits < 1 || fsp.Bits > 64 {
				return nil, fmt.Errorf("field %q: bits must be 1–64", fsp.Name)
			}
			f.bits = fsp.Bits
		default:
			return nil, fmt.Errorf("field %q: needs bytes or bits", fsp.Name)
		}
		if f.le && (fsp.Bytes == 0) {
			return nil, fmt.Errorf("field %q: le applies only to byte fields", fsp.Name)
		}
		if fsp.Name != "" {
			if names[fsp.Name] {
				return nil, fmt.Errorf("field name %q is used twice", fsp.Name)
			}
			names[fsp.Name] = true
			local[fsp.Name] = i
		}
		if def.wholeBytes && (!f.aligned() || f.bits < 8*def.minBytes) {
			return nil, fmt.Errorf("field %q: %s must be %d–8 whole bytes", fsp.Name, def.name, def.minBytes)
		}
		for p := range fieldParamNames {
			fp := fieldParam(p)
			if !fsp.set(fp) || def.takesIn(fp, tpl) {
				continue
			}
			if def.takesIn(fp, true) {
				return nil, fmt.Errorf("field %q: %s applies to kind %s only in an inject template", fsp.Name, fieldParamGroups[p], fsp.Kind)
			}
			return nil, fmt.Errorf("field %q: %s does not apply to kind %s", fsp.Name, fieldParamGroups[p], fsp.Kind)
		}
		if fsp.Mask != nil || fsp.Varint {
			l.level = max(l.level, levelFormatTail)
		}
		switch k {
		case fConst:
			if fsp.Value == nil {
				return nil, fmt.Errorf("field %q: const needs a value", fsp.Name)
			}
			f.value = *fsp.Value
			if f.value&^f.mask() != 0 {
				return nil, fmt.Errorf("field %q: value %d does not fit %d bits", fsp.Name, f.value, f.bits)
			}
			if fsp.Mask != nil {
				f.cmask = *fsp.Mask
				if f.cmask == 0 || f.cmask&^f.mask() != 0 || f.value&^f.cmask != 0 {
					return nil, fmt.Errorf("field %q: mask must be nonzero, fit %d bits and cover value", fsp.Name, f.bits)
				}
				if f.le {
					return nil, fmt.Errorf("field %q: a masked const is big-endian", fsp.Name)
				}
			}
		case fHex:
			b, err := decodeHex(fsp.Hex)
			if err != nil || len(b) == 0 || len(b) > maxTemplateRun {
				return nil, fmt.Errorf("field %q: hex must be 1–%d bytes of hex", fsp.Name, maxTemplateRun)
			}
			f.hex, f.bits = b, 8*len(b)
		case fChoice:
			if len(fsp.Options) < 1 || len(fsp.Options) > maxChoiceOptions {
				return nil, fmt.Errorf("field %q: choice takes 1–%d options", fsp.Name, maxChoiceOptions)
			}
			for _, o := range fsp.Options {
				b, err := decodeHex(o)
				if err != nil || len(b) == 0 || len(b) > maxTemplateRun {
					return nil, fmt.Errorf("field %q: each option must be 1–%d bytes of hex", fsp.Name, maxTemplateRun)
				}
				f.opts = append(f.opts, b)
			}
			// Prefix-free, so at most one option reads at an offset and a
			// tail parses one way (tailMatches).
			for a, x := range f.opts {
				for _, y := range f.opts[a+1:] {
					if bytes.HasPrefix(x, y) || bytes.HasPrefix(y, x) {
						return nil, fmt.Errorf("field %q: choice options must differ and none may begin another", fsp.Name)
					}
				}
			}
		case fCounter:
			f.step = 1
			if fsp.Step != nil {
				f.step = *fsp.Step
			}
			switch fsp.Advance {
			case "", "on_send":
			case "per_message":
				f.perMessage = true
			default:
				return nil, fmt.Errorf("field %q: advance must be on_send or per_message", fsp.Name)
			}
			if fsp.Start != nil {
				var s string
				var n uint64
				if json.Unmarshal(fsp.Start, &s) == nil {
					switch s {
					case "zero":
					case "random":
						f.ctrStart = 1
					default:
						return nil, fmt.Errorf("field %q: start must be zero, random or a number", fsp.Name)
					}
				} else if json.Unmarshal(fsp.Start, &n) == nil {
					f.ctrStart, f.ctrStartVal = 2, n&f.mask()
				} else {
					return nil, fmt.Errorf("field %q: start must be zero, random or a number", fsp.Name)
				}
			}
		case fTimestamp:
			switch fsp.Unit {
			case "us":
				f.unitNS = 1e3
			case "ms":
				f.unitNS = 1e6
			case "s":
				f.unitNS = 1e9
			default:
				return nil, fmt.Errorf("field %q: unit must be us, ms or s", fsp.Name)
			}
			switch fsp.Epoch {
			case "", "engine_start":
			case "unix":
				f.unix = true
				// Freshness checks need a timestamp that never wraps in practice:
				// one that repeats every 49 days (32-bit ms) would let a captured
				// datagram look fresh again long after the replay cache forgot it.
				if f.unitNS >= 1e6 && wrapsAfterCentury(f.bits, f.unitNS) && l.unixTS < 0 {
					l.unixTS = i
				}
			default:
				return nil, fmt.Errorf("field %q: epoch must be engine_start or unix", fsp.Name)
			}
		case fLength:
			switch fsp.Of {
			case "payload":
				f.lenOf = lenPayload
			case "padding":
				f.lenOf = lenPadding
			case "datagram":
				f.lenOf = lenDatagram
			case "rest":
				if !tpl {
					return nil, fmt.Errorf("field %q: length of rest applies only in an inject template", fsp.Name)
				}
				f.lenOf = lenRest
				l.level = max(l.level, templateOfLevel["rest"])
			default:
				return nil, fmt.Errorf("field %q: length of must be payload, padding, datagram or rest", fsp.Name)
			}
			f.adjust = fsp.Adjust
			if fsp.Varint {
				if !f.aligned() || f.le || (f.bits != 8 && f.bits != 16 && f.bits != 32 && f.bits != 64) {
					return nil, fmt.Errorf("field %q: a varint length is 1, 2, 4 or 8 big-endian bytes", fsp.Name)
				}
				f.varint = true
			}
		case fTag:
			if l.tagField >= 0 {
				return nil, errors.New("only one tag per header")
			}
			l.tagField = i
		case fMessage:
			if l.msgField >= 0 {
				return nil, errors.New("only one message field per header")
			}
			l.msgField = i
		case fConnID:
			if l.connF >= 0 {
				return nil, errors.New("only one conn_id field per header")
			}
			l.connF = i
		}
		if k == fChoice {
			tail = true
		}
		if tail {
			// From a choice on, a field's offset depends on what the
			// choice before it drew, so it is laid out per datagram.
			if f.kind == fConst && (f.bits%8 != 0 || f.le) {
				return nil, fmt.Errorf("field %q: a const after a choice is whole big-endian bytes", fsp.Name)
			}
			if f.kind == fRandom && f.bits%8 != 0 {
				return nil, fmt.Errorf("field %q: random after a choice is whole bytes", fsp.Name)
			}
			f.bitOff = -1
			lo, hi := f.bits/8, f.bits/8
			if k == fChoice {
				lo, hi = maxTemplateRun, 0
				for _, o := range f.opts {
					lo, hi = min(lo, len(o)), max(hi, len(o))
				}
			}
			l.tailMin += lo
			l.tailMax += hi
			l.tail = append(l.tail, f)
			continue
		}
		bit += f.bits
		l.fields = append(l.fields, f)
	}
	if bit%8 != 0 {
		return nil, fmt.Errorf("header fields total %d bits, not a whole number of bytes", bit)
	}
	l.hdrLen = bit / 8
	// Resolve references within the layer.
	for i := range l.fields {
		f := &l.fields[i]
		if f.kind != fEcho && f.kind != fEchoDelta {
			continue
		}
		j, ok := local[fs[i].Of]
		if ok && j >= len(l.fields) {
			return nil, fmt.Errorf("field %q: of names %q, which follows a choice", f.name, fs[i].Of)
		}
		if ok && (l.fields[j].kind == fHex || l.fields[j].bits > 64) {
			return nil, fmt.Errorf("field %q: of names %q, which has no value to echo", f.name, fs[i].Of)
		}
		if !ok {
			return nil, fmt.Errorf("field %q: of names %q, which is not a field of the same header", f.name, fs[i].Of)
		}
		if j == i {
			return nil, fmt.Errorf("field %q refers to itself", f.name)
		}
		if f.kind == fEchoDelta && l.fields[j].kind != fTimestamp {
			return nil, fmt.Errorf("field %q: echo_delta needs a timestamp field", f.name)
		}
		f.of = j
	}
	return l, nil
}

func (p *Program) compileFraming(fr *FramingSpec, nfields *int, names map[string]bool, nextID func() int) error {
	st := fr.Stages
	if len(st) == 0 {
		return errors.New("framing: no stages")
	}
	if len(st) > capStages {
		return fmt.Errorf("framing: %d stages, over the cap of %d", len(st), capStages)
	}
	var cipherStage *StageSpec
	for i := range st {
		s := &st[i]
		kinds := 0
		for _, set := range []bool{s.Cipher != "", s.Fragment != nil, s.Pad != nil} {
			if set {
				kinds++
			}
		}
		if kinds > 1 {
			return fmt.Errorf("framing.stages[%d]: a stage is one of cipher, fragment, pad or header", i)
		}
		hasControl := s.Messages != nil || s.ConnID != nil || s.Handshake != nil || s.UnauthenticatedReplies != ""
		switch {
		case s.Cipher != "":
			if i != len(st)-1 {
				return fmt.Errorf("framing.stages[%d]: the cipher must be the outermost stage", i)
			}
			if s.Header != nil || hasControl {
				return fmt.Errorf("framing.stages[%d]: a cipher stage has no header", i)
			}
			cipherStage = s
		case s.Fragment != nil:
			if i != 0 {
				return fmt.Errorf("framing.stages[%d]: fragment must be the innermost stage", i)
			}
			if s.Header != nil || hasControl {
				return fmt.Errorf("framing.stages[%d]: put the fragment header inside fragment", i)
			}
			l, fc, err := p.compileFragment(s.Fragment, nfields, names, nextID)
			if err != nil {
				return fmt.Errorf("framing.stages[%d]: %w", i, err)
			}
			p.frag = fc
			p.layers = append(p.layers, l)
		default:
			if s.IV != nil || s.Salt != "" || s.Nonce != nil || s.NoncePad != "" {
				return fmt.Errorf("framing.stages[%d]: iv, salt and nonce belong to a cipher stage", i)
			}
			if s.Header == nil {
				return fmt.Errorf("framing.stages[%d]: empty stage", i)
			}
			l, err := compileFields(s.Header, names, nfields, true)
			if err != nil {
				return fmt.Errorf("framing.stages[%d]: %w", i, err)
			}
			if s.Pad != nil {
				if err := compilePad(l, s.Pad, nextID); err != nil {
					return fmt.Errorf("framing.stages[%d]: %w", i, err)
				}
			}
			p.layers = append(p.layers, l)
			if hasControl {
				// Validated once the wire layer is known.
				if i != len(st)-1 && !(i == len(st)-2 && st[len(st)-1].Cipher != "") {
					return fmt.Errorf("framing.stages[%d]: messages, conn_id and handshake belong to the outermost header", i)
				}
			}
		}
	}
	if len(p.layers) == 0 || p.layers[len(p.layers)-1].frag {
		return errors.New("framing: the outermost stage before any cipher must be a header or pad stage")
	}
	wireIdx := len(st) - 1
	if cipherStage != nil {
		wireIdx--
	}
	ws := &st[wireIdx]
	w := p.wire()
	// Fields that only make sense on the wire header.
	for li, l := range p.layers {
		for _, f := range l.fields {
			isWire := li == len(p.layers)-1
			switch d := fieldKindByID[f.kind]; {
			case d.wireOnly && !isWire:
				return fmt.Errorf("field %q: %s fields belong to the outermost header", f.name, d.name)
			case d.fragOnly && !l.frag:
				return fmt.Errorf("field %q: %s belongs in a fragment header", f.name, d.name)
			case !isWire && f.formatTail():
				return fmt.Errorf("field %q: masked consts, hex, choice, random runs past 8 bytes, lengths of the rest and varints belong to the outermost header", f.name)
			}
		}
	}
	for li, l := range p.layers {
		if li != len(p.layers)-1 && len(l.tail) > 0 {
			return fmt.Errorf("field %q: a choice belongs to the outermost header", l.tail[0].name)
		}
	}
	if w.level >= levelFormatTail {
		p.level = max(p.level, levelFramingTail)
	}
	if err := p.compileControl(ws, w); err != nil {
		return err
	}
	// The no-amplification rule compares a reply with the datagram that
	// draws it, header to header; a tail drawn per datagram could make the
	// reply's longer.
	if len(p.hsReply) > 0 && w.tailMin != w.tailMax {
		return errors.New("handshake.responder: a reply's header must be no longer than its trigger's, so a header with replies needs choices whose options share a length")
	}
	for _, f := range w.fields {
		if f.kind != fLength || !f.varint && f.lenOf != lenRest {
			continue
		}
		if f.lenOf == lenPadding {
			return fmt.Errorf("field %q: a padding length is plain", f.name)
		}
		// Its value at the shortest and the longest datagram must fit. A
		// data datagram carries every inner header but a fragment stage's
		// inside the outermost one, and a control message none.
		inner := 0
		for li, l := range p.layers[:len(p.layers)-1] {
			if p.frag == nil || li != 0 {
				inner += l.hdrLen
			}
		}
		for _, m := range p.msgs {
			if !m.payload {
				inner = 0
			}
		}
		lo := inner // the outermost header's payload
		if f.lenOf != lenPayload {
			lo += w.hdrLen + w.tailMin
		}
		if _, ok := f.lengthAt(lo); !ok {
			return fmt.Errorf("field %q: can't hold the length of the shortest datagram", f.name)
		}
		if _, ok := f.lengthAt(p.lim.wire); !ok {
			return fmt.Errorf("field %q: too narrow for %d-byte datagrams", f.name, p.lim.wire)
		}
	}
	if w.tagField >= 0 {
		p.needsKey = true
	}
	if cipherStage != nil {
		if err := p.compileCipher(cipherStage, w); err != nil {
			return err
		}
		p.needsKey = true
	}
	// Per-peer state slots.
	for _, l := range p.layers {
		for i := range l.fields {
			f := &l.fields[i]
			switch f.kind {
			case fCounter:
				f.ctrSlot = p.ctrSlots
				p.ctrSlots++
			case fEcho:
				t := &l.fields[f.of]
				if t.recvSlot < 0 {
					t.recvSlot = p.recvSlots
					p.recvSlots++
				}
			case fEchoDelta:
				f.recvSlot = p.recvSlots
				p.recvSlots++
			}
		}
	}
	if p.ctrSlots > maxCounterSlots {
		return fmt.Errorf("framing: %d counter fields, over the cap of %d (per-peer state is fixed-size)", p.ctrSlots, maxCounterSlots)
	}
	if p.recvSlots > maxRecvSlots {
		return fmt.Errorf("framing: %d echoed fields, over the cap of %d (per-peer state is fixed-size)", p.recvSlots, maxRecvSlots)
	}
	for _, l := range p.layers {
		p.overhead += l.hdrLen + l.tailMax // a tail's longest
	}
	if p.lim.wire-p.overhead < minInitialLength {
		return fmt.Errorf("framing: a %d-byte wire cap less %d bytes of overhead can't carry QUIC's %d-byte Initial", p.lim.wire, p.overhead, minInitialLength)
	}
	if p.overhead > p.lim.overhead {
		return fmt.Errorf("framing: overhead is %d bytes, over the cap of %d (QUIC's 1200-byte Initials must fit the 1232-byte IPv6 minimum)", p.overhead, p.lim.overhead)
	}
	for _, l := range p.layers {
		if l.pad != nil && l.pad.size.hi > int64(p.lim.wire) {
			return fmt.Errorf("framing: padding to %d bytes exceeds the %d-byte wire cap", l.pad.size.hi, p.lim.wire)
		}
	}
	return nil
}

func compilePad(l *layer, ps *PadSpec, nextID func() int) error {
	d, err := compileDist(ps.WireSize, "pad.wire_size", nextID(), false)
	if err != nil {
		return err
	}
	if d.lo < 0 {
		return errors.New("pad.wire_size: negative size")
	}
	pc := &padCfg{size: d}
	switch ps.Fill {
	case "", "random":
	case "zero":
		pc.zeroFill = true
	default:
		return fmt.Errorf("pad.fill must be random or zero, not %q", ps.Fill)
	}
	switch ps.After {
	case "", "header":
	case "payload":
		pc.atEnd = true
	default:
		return fmt.Errorf("pad.after must be header or payload, not %q", ps.After)
	}
	for i, f := range l.fields {
		if f.kind != fLength || f.lenOf != lenPadding {
			continue
		}
		if ps.LengthField != "" && f.name != ps.LengthField {
			continue
		}
		if l.padField >= 0 {
			return errors.New("pad: more than one length-of-padding field; name one with length_field")
		}
		l.padField = i
	}
	if l.padField < 0 {
		return errors.New("pad: the stage's header needs a length field of padding, or the padding cannot be removed")
	}
	if pf := l.fields[l.padField]; d.hi > int64(pf.mask()) {
		return fmt.Errorf("pad: length field %q is too narrow for %d bytes of padding", pf.name, d.hi)
	}
	l.pad = pc
	return nil
}

func (p *Program) compileFragment(fs *FragmentSpec, nfields *int, names map[string]bool, nextID func() int) (*layer, *fragCfg, error) {
	l, err := compileFields(fs.Header, names, nfields, false)
	if err != nil {
		return nil, nil, fmt.Errorf("fragment: %w", err)
	}
	l.frag = true
	fc := &fragCfg{selByte: fs.Select.Byte, selMask: fs.Select.Mask, selEq: fs.Select.Equals, idxField: -1, countField: -1, msgIDField: -1}
	if fc.selByte < 0 || fc.selByte >= capWire || fc.selMask == 0 || fc.selEq&^fc.selMask != 0 {
		return nil, nil, errors.New("fragment.select: needs a byte, a nonzero mask, and equals within the mask")
	}
	fc.count, err = compileDist(fs.Count, "fragment.count", nextID(), false)
	if err != nil {
		return nil, nil, err
	}
	if fc.count.lo < 2 || fc.count.hi > int64(p.lim.fragments) {
		return nil, nil, fmt.Errorf("fragment.count: must be 2–%d", p.lim.fragments)
	}
	for i, f := range l.fields {
		switch {
		case f.kind == fFragIndex:
			fc.idxField = i
		case f.kind == fFragCount:
			fc.countField = i
		case f.kind == fCounter && f.perMessage:
			fc.msgIDField = i
		}
	}
	if fc.idxField < 0 || fc.countField < 0 || fc.msgIDField < 0 {
		return nil, nil, errors.New("fragment: header needs fragment_index, fragment_count and a per_message counter (the message ID)")
	}
	if int64(l.fields[fc.countField].mask()) < fc.count.hi {
		return nil, nil, errors.New("fragment: fragment_count field is too narrow for the count")
	}
	if int64(l.fields[fc.idxField].mask()) < fc.count.hi-1 {
		return nil, nil, errors.New("fragment: fragment_index field is too narrow for the count")
	}
	// The fragment header must itself satisfy select, or the decoder could not
	// tell a fragment from an unfragmented datagram.
	if fc.selByte >= l.hdrLen {
		return nil, nil, errors.New("fragment.select: the selected byte must lie in the fragment header")
	}
	for b := 0; b < 8; b++ {
		bitMask := byte(0x80) >> b
		if fc.selMask&bitMask == 0 {
			continue
		}
		pos := fc.selByte*8 + b
		v, ok := constBit(l, pos)
		if !ok || (v != (fc.selEq&bitMask != 0)) {
			return nil, nil, errors.New("fragment.select: the fragment header's const fields must match select, so fragments are recognisable")
		}
	}
	if fs.Pad != nil {
		if err := compilePad(l, fs.Pad, nextID); err != nil {
			return nil, nil, fmt.Errorf("fragment: %w", err)
		}
	}
	r := fs.Reassembly
	if r.TTLMS <= 0 || r.TTLMS > 60000 || r.MaxPerPeer <= 0 || r.MaxPerPeer > 64 || r.MaxTotal <= 0 || r.MaxTotal > 65536 {
		return nil, nil, errors.New("fragment.reassembly: ttl_ms 1–60000, max_per_peer 1–64 and max_total 1–65536 are required")
	}
	fc.ttlNS, fc.maxPerPeer, fc.maxTotal = int64(r.TTLMS)*1e6, r.MaxPerPeer, r.MaxTotal
	return l, fc, nil
}

// constBit reports the value of header bit pos if a const field sets it.
func constBit(l *layer, pos int) (bool, bool) {
	for _, f := range l.fields {
		if pos < f.bitOff || pos >= f.bitOff+f.bits {
			continue
		}
		at := pos - f.bitOff // the bit's index in the field, from the top
		switch {
		case f.kind == fHex:
			return f.hex[at/8]>>(7-at%8)&1 == 1, true
		case f.kind == fLength && f.varint && at < 2:
			// A varint's top two bits give its width.
			return f.encodeLen(0)>>(f.bits-1-at)&1 == 1, true
		case f.kind != fConst || f.le:
			return false, false
		}
		shift := f.bits - 1 - at
		if f.fixedMask()>>shift&1 == 0 {
			return false, false // a masked const's random bit
		}
		return (f.value>>shift)&1 == 1, true
	}
	return false, false
}

func (p *Program) compileControl(ws *StageSpec, w *layer) error {
	if w.msgField < 0 {
		if ws.Messages != nil || ws.Handshake != nil {
			return errors.New("messages and handshake need a message field in the header")
		}
	} else {
		if ws.Messages == nil {
			return errors.New("a message field needs messages")
		}
		mf := w.fields[w.msgField]
		// Deterministic order: sort by value.
		seen := map[uint64]bool{}
		for name, m := range ws.Messages {
			if !snakeCase(name) {
				return fmt.Errorf("message %q: a name is lowercase snake_case", name)
			}
			if m.Value&^mf.mask() != 0 {
				return fmt.Errorf("message %q: value %d does not fit the message field", name, m.Value)
			}
			if seen[m.Value] {
				return fmt.Errorf("message %q: value %d is used twice", name, m.Value)
			}
			seen[m.Value] = true
			switch m.ConnID {
			case "", "send":
			case "recv":
			default:
				return fmt.Errorf("message %q: conn_id must be send or recv", name)
			}
			p.msgs = append(p.msgs, message{name: name, value: m.Value, payload: m.Payload, carryRecv: m.ConnID == "recv"})
		}
		sortMessages(p.msgs)
		for i, m := range p.msgs {
			if m.payload {
				if p.dataMsg >= 0 {
					return errors.New("exactly one message may carry a payload")
				}
				p.dataMsg = i
			}
		}
		if p.dataMsg < 0 {
			return errors.New("one message must carry the payload")
		}
	}
	if w.connF >= 0 {
		if w.msgField < 0 {
			return errors.New("a conn_id field needs a message field, which says which ID a datagram carries")
		}
		if ws.ConnID == nil {
			return errors.New("a conn_id field needs conn_id rules")
		}
		c := ws.ConnID
		if c.InitiatorRecv != "random" {
			return errors.New(`conn_id.initiator_recv must be "random"`)
		}
		p.connID = &connIDCfg{}
		switch c.Send {
		case "recv+1":
			p.connID.plusOne = true
		case "recv":
		default:
			return errors.New(`conn_id.send must be "recv+1" or "recv"`)
		}
		if c.ResponderSend != "" && c.ResponderSend != "peer_conn_id" {
			return errors.New(`conn_id.responder_send must be "peer_conn_id"`)
		}
	} else if ws.ConnID != nil {
		return errors.New("conn_id rules need a conn_id field")
	}
	idx := func(name string) (int, error) {
		for i, m := range p.msgs {
			if m.name == name {
				return i, nil
			}
		}
		return -1, fmt.Errorf("unknown message %q", name)
	}
	p.hsReply = map[int]int{}
	if h := ws.Handshake; h != nil {
		for _, s := range h.Initiator {
			i, err := idx(s.Send)
			if err != nil {
				return fmt.Errorf("handshake.initiator: %w", err)
			}
			if s.Before != "first_data" {
				return errors.New(`handshake.initiator: before must be "first_data"`)
			}
			if p.msgs[i].payload {
				return errors.New("handshake.initiator: control messages carry no payload")
			}
			p.hsInit = append(p.hsInit, i)
		}
		if len(p.hsInit) > 4 {
			return errors.New("handshake.initiator: at most 4 messages")
		}
		for _, r := range h.Responder {
			on, err := idx(r.On)
			if err != nil {
				return fmt.Errorf("handshake.responder: %w", err)
			}
			rep, err := idx(r.Reply)
			if err != nil {
				return fmt.Errorf("handshake.responder: %w", err)
			}
			if _, dup := p.hsReply[on]; dup {
				return fmt.Errorf("handshake.responder: message %q has two replies", r.On)
			}
			// The no-amplification rule: a reply is a header-only control
			// message, never longer than the smallest datagram that triggers
			// it (which is at least the same header).
			if p.msgs[rep].payload {
				return errors.New("handshake.responder: a reply must be a control message")
			}
			if w.pad != nil {
				return errors.New("handshake.responder: replies cannot be padded")
			}
			p.hsReply[on] = rep
		}
		// A reply that itself draws a reply would bounce between two peers
		// forever.
		for _, rep := range p.hsReply {
			if _, loops := p.hsReply[rep]; loops {
				return fmt.Errorf("handshake.responder: reply %q is itself answered, so two peers would reply to each other forever", p.msgs[rep].name)
			}
		}
		if h.AdoptOn != "" {
			i, err := idx(h.AdoptOn)
			if err != nil {
				return fmt.Errorf("handshake.adopt_on: %w", err)
			}
			if p.msgs[i].carryRecv {
				return errors.New("handshake.adopt_on: the adopted message must carry the send ID, not conn_id recv")
			}
			p.adoptOn = i
		}
	}
	if p.connID != nil {
		// With send = recv+1, an opener must carry the sender's receive ID
		// (uTP's SYN), or the responder adopts an ID off by one.
		for on := range p.hsReply {
			if p.connID.plusOne && !p.msgs[on].carryRecv {
				return fmt.Errorf("message %q opens a connection under send recv+1, so it needs conn_id recv", p.msgs[on].name)
			}
		}
		// The responder must be able to adopt the connection from data: an
		// opening message can be lost on the path (or refused by the local
		// socket), and nothing on the initiator's side can tell, so without
		// adopt_on one lost datagram strands the connection.
		if p.adoptOn < 0 {
			return errors.New("conn_id needs adopt_on, so a lost opening message does not strand the connection")
		}
		// Every datagram the initiator sends after its handshake is data,
		// so only the data message is sure to reach the responder; adopting
		// on a control message strands the connection when that message is
		// lost or never sent.
		if p.adoptOn != p.dataMsg {
			return fmt.Errorf("handshake.adopt_on: %q is a control message; adopt on the data message, %q, which every connection sends", p.msgs[p.adoptOn].name, p.msgs[p.dataMsg].name)
		}
	}
	switch ws.UnauthenticatedReplies {
	case "", "silent":
	case "mimic":
		p.mimic = true
	default:
		return errors.New(`unauthenticated_replies must be "silent" or "mimic"`)
	}
	return nil
}

func sortMessages(m []message) {
	for i := 1; i < len(m); i++ {
		for j := i; j > 0 && m[j].value < m[j-1].value; j-- {
			m[j], m[j-1] = m[j-1], m[j]
		}
	}
}

func (p *Program) compileCipher(s *StageSpec, w *layer) error {
	c := &cipherCfg{}
	byName := func(name string) (*field, error) {
		for i := range w.fields {
			if w.fields[i].name == name {
				return &w.fields[i], nil
			}
		}
		return nil, fmt.Errorf("cipher: %q is not a field of the outermost header", name)
	}
	overlapsTag := func(r [2]int) bool {
		if w.tagField < 0 {
			return false
		}
		t := w.fields[w.tagField]
		return r[0] < t.byteOff()+t.bits/8 && t.byteOff() < r[1]
	}
	switch s.Cipher {
	case "aes-256-ctr":
		c.kind = cipherAESCTR
		if s.Salt != "" || s.Nonce != nil || s.NoncePad != "" {
			return errors.New("cipher: aes-256-ctr takes iv, not salt or nonce")
		}
		if s.IV == nil {
			return errors.New("cipher: aes-256-ctr needs an iv")
		}
		total := 0
		for _, r := range s.IV.HeaderBytes {
			if r[0] < 0 || r[1] <= r[0] || r[1] > w.hdrLen {
				return fmt.Errorf("cipher.iv: range [%d, %d) is outside the %d-byte header", r[0], r[1], w.hdrLen)
			}
			if overlapsTag(r) {
				return errors.New("cipher.iv: the iv cannot include the tag, which is computed after encryption")
			}
			total += r[1] - r[0]
		}
		c.ivRanges = append([][2]int(nil), s.IV.HeaderBytes...)
		c.blockCounter = s.IV.BlockCounter
		if c.blockCounter < 4 || c.blockCounter > 8 {
			return errors.New("cipher.iv: block_counter must be 4–8 bytes, so per-packet fields sit in the nonce, not in the bits CTR increments")
		}
		if total+c.blockCounter > 16 {
			return fmt.Errorf("cipher.iv: %d header bytes and a %d-byte block counter exceed the 16-byte block", total, c.blockCounter)
		}
		switch s.IV.Pad {
		case "", "zero":
		case "key":
			c.ivPadKey = true
		default:
			return errors.New(`cipher.iv.pad must be "key" or "zero"`)
		}
		if err := checkNonceEntropy(w, c.ivRanges); err != nil {
			return fmt.Errorf("cipher.iv: %w", err)
		}
	case "blake2b256-xor":
		c.kind = cipherBlake2bXor
		if s.IV != nil || s.Nonce != nil || s.NoncePad != "" {
			return errors.New("cipher: blake2b256-xor takes a salt, not iv or nonce")
		}
		f, err := byName(s.Salt)
		if err != nil {
			return err
		}
		if f.kind != fRandom || !f.aligned() || f.bits < 64 {
			return errors.New("cipher.salt: must name a random field of at least 8 whole bytes")
		}
		c.saltOff, c.saltLen = f.byteOff(), f.bits/8
	case "chacha20":
		c.kind = cipherChaCha20
		if s.IV != nil || s.Salt != "" {
			return errors.New("cipher: chacha20 takes nonce, not iv or salt")
		}
		total := 0
		for _, n := range s.Nonce {
			f, err := byName(n)
			if err != nil {
				return err
			}
			if !f.aligned() {
				return fmt.Errorf("cipher.nonce: field %q is not whole bytes", n)
			}
			if f.kind == fTag {
				return errors.New("cipher.nonce: the nonce cannot include the tag")
			}
			r := [2]int{f.byteOff(), f.byteOff() + f.bits/8}
			c.nonceRanges = append(c.nonceRanges, r)
			total += r[1] - r[0]
		}
		if total > 12 {
			return errors.New("cipher.nonce: fields exceed the 12-byte nonce")
		}
		switch s.NoncePad {
		case "", "zero":
		case "key":
			c.ivPadKey = true
		default:
			return errors.New(`cipher.nonce_pad must be "key" or "zero"`)
		}
		if err := checkNonceEntropy(w, c.nonceRanges); err != nil {
			return fmt.Errorf("cipher.nonce: %w", err)
		}
	default:
		return fmt.Errorf("cipher: unknown cipher %q", s.Cipher)
	}
	p.cipher = c
	return nil
}

// checkNonceEntropy enforces that a nonce changes on every packet and has at
// least 32 bits of entropy, so two packets never share keystream (§3.2).
func checkNonceEntropy(w *layer, ranges [][2]int) error {
	entropy, perPacket := 0, false
	for _, f := range w.fields {
		if f.kind != fCounter && f.kind != fRandom && f.kind != fTimestamp {
			continue
		}
		var covered int
		if f.kind == fRandom {
			covered = coveredBits(&f, ranges)
		} else {
			// A counter or clock changes from its low-order end, so only the
			// contiguous low-order bits the nonce covers vary, and a counter
			// stepping by s leaves its low tz(s) bits fixed.
			covered = coveredLowBits(&f, ranges)
			if f.kind == fCounter {
				if f.step == 0 {
					continue
				}
				covered -= min(covered, bits.TrailingZeros64(f.step))
			}
		}
		if covered == 0 {
			continue
		}
		entropy += covered
		if f.kind == fRandom || (f.kind == fCounter && !f.perMessage) {
			perPacket = true
		}
	}
	if !perPacket {
		return errors.New("must include an on_send counter or a random field, which changes on every packet")
	}
	// Without a counter, uniqueness rests on random bits alone, and random
	// nonces collide at about the square root of their space: 48 bits are
	// likely to repeat within 2^24 packets under one key.
	counter, random := false, 0
	for _, f := range w.fields {
		switch {
		case f.kind == fCounter && !f.perMessage && f.step != 0 && coveredLowBits(&f, ranges) > bits.TrailingZeros64(f.step):
			counter = true
		case f.kind == fRandom:
			random += coveredBits(&f, ranges)
		}
	}
	if !counter && random < 64 {
		return fmt.Errorf("relies on %d random bits with no on_send counter; random-only nonces need at least 64 to avoid birthday collisions", random)
	}
	if entropy < 32 {
		return fmt.Errorf("covers %d bits of counter, timestamp or random fields; at least 32 are required", entropy)
	}
	// Per-flow randomness keeps two flows under one key from walking the
	// same nonce sequence: random fields, randomly started counters and
	// connection IDs differ between flows.
	perFlow := 0
	for _, f := range w.fields {
		if f.kind == fRandom || f.kind == fConnID || (f.kind == fCounter && f.ctrStart == 1) {
			perFlow += coveredBits(&f, ranges)
		}
	}
	if perFlow < 32 {
		return fmt.Errorf("covers %d bits that differ between flows (random fields, randomly started counters, connection IDs); at least 32 are required, or flows sharing a key repeat each other's keystream", perFlow)
	}
	return nil
}

// wireBit is the header bit position holding value bit j (0 = least
// significant) of f.
func wireBit(f *field, j int) int {
	if f.le {
		return f.bitOff + (j/8)*8 + 7 - j%8
	}
	return f.bitOff + f.bits - 1 - j
}

func inRanges(pos int, ranges [][2]int) bool {
	for _, r := range ranges {
		if pos >= r[0]*8 && pos < r[1]*8 {
			return true
		}
	}
	return false
}

func coveredBits(f *field, ranges [][2]int) int {
	n := 0
	for j := 0; j < f.bits; j++ {
		if inRanges(wireBit(f, j), ranges) {
			n++
		}
	}
	return n
}

func coveredLowBits(f *field, ranges [][2]int) int {
	n := 0
	for n < f.bits && inRanges(wireBit(f, n), ranges) {
		n++
	}
	return n
}

func (p *Program) compileOuter(s string) error {
	switch s {
	case "":
		if len(p.layers) == 0 {
			p.outer = OuterQUIC
		} else {
			p.outer = OuterOpaque
		}
		return nil
	case "quic":
		p.outer = OuterQUIC
	case "dtls":
		p.outer = OuterDTLS
	case "utp":
		p.outer = OuterUTP
	case "opaque":
		p.outer = OuterOpaque
		return nil
	default:
		return fmt.Errorf("outer: unknown value %q", s)
	}
	if len(p.layers) == 0 {
		if p.outer != OuterQUIC {
			return errors.New("outer: a spec without framing puts QUIC on the wire")
		}
		return nil
	}
	w := p.wire()
	byteVal := func(lo, n int) (uint64, bool) {
		var v uint64
		for b := lo; b < lo+n; b++ {
			bit, ok := constBit(w, b)
			if !ok {
				return 0, false
			}
			v <<= 1
			if bit {
				v |= 1
			}
		}
		return v, true
	}
	switch p.outer {
	case OuterQUIC:
		form, ok1 := constBit(w, 0)
		fixed, ok2 := constBit(w, 1)
		if !ok1 || !ok2 || !fixed {
			return errors.New("outer: quic requires const header-form and fixed bits (0x40 set) in the first byte")
		}
		_ = form
	case OuterUTP:
		v, ok := byteVal(4, 4)
		if !ok || v != 1 || w.msgField < 0 || w.fields[w.msgField].bitOff != 0 || w.fields[w.msgField].bits != 4 {
			return errors.New("outer: utp requires a 4-bit message type and a const version nibble of 1 in the first byte")
		}
	case OuterDTLS:
		v, ok := byteVal(0, 8)
		if !ok || v < 20 || v > 63 {
			return errors.New("outer: dtls requires a const first byte in 20–63 (RFC 7983)")
		}
	}
	return nil
}

// normalizes reports whether the spec's client Initials carry engine
// operations, which the server's normalizer undoes (§3.4, §17.4 item 7).
func (p *Program) normalizes() bool {
	return p.init != nil && p.init.engine || p.engineRules
}

func (p *Program) classify() {
	switch {
	case p.stream != nil:
		// Only a glamour server reads the stream's framing.
		p.class = Engine
	case p.normalizes():
		// A stock server closes the connection on these Initials.
		p.class = Engine
	case len(p.layers) == 0:
		p.class = ClientOnly
	case p.matchSalamander():
		p.class, p.stock = StockCompatible, &StockObfs{Type: "salamander"}
	case p.matchGecko():
		p.class = StockCompatible
	default:
		p.class = Engine
	}
}

func (p *Program) isSalamanderTail(layers []*layer) bool {
	if len(layers) != 1 || p.cipher == nil || p.cipher.kind != cipherBlake2bXor || p.kdf != "raw" {
		return false
	}
	l := layers[0]
	// A stock inbound reads a fixed 8-byte salt and nothing after it.
	return len(l.fields) == 1 && len(l.tail) == 0 && l.fields[0].kind == fRandom && l.fields[0].bits == 64 && l.pad == nil && p.cipher.saltOff == 0
}

func (p *Program) matchSalamander() bool {
	return p.frag == nil && p.isSalamanderTail(p.layers)
}

func (p *Program) matchGecko() bool {
	if p.frag == nil || len(p.layers) != 2 || !p.isSalamanderTail(p.layers[1:]) {
		return false
	}
	f, l := p.frag, p.layers[0]
	if f.selByte != 0 || f.selMask != 0x80 || f.selEq != 0x80 {
		return false
	}
	if f.count.kind != distUniform || f.count.lo != 2 || f.count.hi != 8 || f.count.perFlow {
		return false
	}
	want := []struct {
		kind uint8
		bits int
	}{{fConst, 8}, {fCounter, 8}, {fFragIndex, 4}, {fFragCount, 4}, {fLength, 16}}
	if len(l.fields) != len(want) {
		return false
	}
	for i, w := range want {
		if l.fields[i].kind != w.kind || l.fields[i].bits != w.bits || l.fields[i].le {
			return false
		}
	}
	if l.fields[0].value != 0x80 || !l.fields[1].perMessage || l.fields[4].lenOf != lenPadding || l.fields[4].adjust != 0 {
		return false
	}
	pc := l.pad
	if pc == nil || pc.zeroFill || pc.atEnd || pc.size.kind != distUniform || pc.size.perFlow {
		return false
	}
	p.stock = &StockObfs{Type: "gecko", MinPacketSize: int(pc.size.lo), MaxPacketSize: int(pc.size.hi)}
	return true
}

func (p *Program) warn() {
	// Engine-class Initial rewrites still leave the Initial readable, so
	// the v1 note applies to them as to client_only specs.
	engineInitial := p.class == Engine && p.normalizes()
	if p.class != ClientOnly && !engineInitial {
		return
	}
	// The censors match QUIC v1 in the Initial, which is the first version
	// listed; v2 further down the list is never what they see.
	if vs := p.transport.Versions(); len(vs) > 0 && vs[0] == quicVersion1 {
		fix := "put v2 first"
		if len(vs) == 1 {
			fix = "add v2 and list it first (servers already accept it)"
		}
		p.notes = append(p.notes, "transport.quic.versions starts with v1, so every connection opens with a v1 Initial that the GFW and TSPU can read; "+fix+" to evade their SNI filters (§4.7)")
	}
	// A note, not a warning: any real HTTP/3 server answers an unknown
	// version the same way, so the reply doesn't single out hysteria2, and
	// the version-negotiation trick is a documented working circumvention
	// against the GFW (Zohaib et al. §7).
	if p.class != ClientOnly {
		return
	}
	for i, pr := range p.preludes {
		if pr.longHeaderAtLeast1200(p.lim.wire) {
			p.notes = append(p.notes, fmt.Sprintf(
				"prelude[%d] emits a long-header datagram of 1200 bytes or more; a stock hysteria2 server answers it with Version Negotiation, as any QUIC server would (§4.2). A glamour inbound running the spec drops it instead", i))
		}
	}
	for _, pr := range p.ruleInjects {
		if pr.longHeaderAtLeast1200(p.lim.wire) {
			p.notes = append(p.notes, "a rule injects a long-header datagram of 1200 bytes or more; a stock hysteria2 server answers it with Version Negotiation, as any QUIC server would (§4.2). A glamour inbound running the spec drops it instead")
			break
		}
	}
}

// Name is the spec's label.
func (p *Program) Name() string { return p.name }

// Class reports how the server must be configured.
func (p *Program) Class() Class { return p.class }

// Level is the minimum glamour_v1.N client feature level the spec needs.
func (p *Program) Level() int { return p.level }

// MaxOverhead is the largest framing overhead per wire datagram: the bytes
// of every header the stages add, with the outermost one's longest tail.
func (p *Program) MaxOverhead() int { return p.overhead }

// Hash is the SHA-256 of the spec's canonical JSON: the bandit arm ID.
func (p *Program) Hash() [32]byte { return p.hash }

// HashHex is Hash in lowercase hex.
func (p *Program) HashHex() string { return hex.EncodeToString(p.hash[:]) }

// ContentHashHex is HashHex of the spec without its name: specs that differ
// only in name share it, so a cache of results keyed on it (§19.3) doesn't
// run a renamed spec again.
func (p *Program) ContentHashHex() string { return hex.EncodeToString(p.content[:]) }

// CanonicalJSON is the spec as hashed: sorted keys, no whitespace.
func (p *Program) CanonicalJSON() []byte { return bytes.Clone(p.canonical) }

// Outer is what the wire claims to be.
func (p *Program) Outer() Outer { return p.outer }

// Masquerade reports whether unauthenticated flows may be forwarded to a
// masquerade target for this spec (§5.1): the outer protocol is QUIC, every
// datagram and prelude is tagged, and the class is Engine.
func (p *Program) Masquerade() bool { return p.masq }

// Warnings lists problems that don't stop compilation. Strict compilation
// rejects them.
func (p *Program) Warnings() []string { return append([]string(nil), p.warnings...) }

// Notes lists behaviour worth knowing that isn't a problem; Strict
// compilation ignores them.
func (p *Program) Notes() []string { return append([]string(nil), p.notes...) }

// Stock returns the sing-quic native obfs a StockCompatible spec matches.
func (p *Program) Stock() (StockObfs, bool) {
	if p.stock == nil {
		return StockObfs{}, false
	}
	return *p.stock, true
}

// HasFraming reports whether the spec rewrites QUIC datagrams.
func (p *Program) HasFraming() bool { return len(p.layers) > 0 }

// QUICHints returns the QUIC options the spec needs. df reports whether the
// socket under the engine has Don't Fragment set.
func (p *Program) QUICHints(df bool) QUICHints {
	// A rewritten Initial may grow; leave room so it still fits the IPv6
	// minimum.
	o := p.overhead + p.initialGrowth()
	size := min(max(1232-o, 1200), 1452-o)
	disable := !df
	if p.HasFraming() {
		// Framed datagrams are held to the wire cap. quic-go probes up to
		// 1452 bytes, and a cap that can't carry that plus the overhead would
		// make a probe fail fatally rather than look like loss, so discovery
		// stays off. Unframed QUIC packets aren't capped (the cap then only
		// bounds preludes), so neither rule applies to them.
		size = min(size, p.lim.wire-o)
		disable = disable || p.lim.wire-o < 1452
	}
	return QUICHints{InitialPacketSize: uint16(size), DisablePathMTUDiscovery: disable}
}

// parseHexVersion reads a "0x…" QUIC version.
func parseHexVersion(s string) (uint32, error) {
	if !strings.HasPrefix(s, "0x") {
		return 0, fmt.Errorf("version %q: want reserved_random, draft_random or 0x-prefixed hex", s)
	}
	v, err := strconv.ParseUint(s[2:], 16, 32)
	if err != nil {
		return 0, fmt.Errorf("version %q: %w", s, err)
	}
	if v == 0 {
		return 0, errors.New("version 0 denotes Version Negotiation")
	}
	return uint32(v), nil
}
