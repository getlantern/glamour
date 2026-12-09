package glamour

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

//go:embed specs/*.json
var builtinFS embed.FS

// BuiltinNames lists the specs compiled into this build: the five existing
// mechanisms as specs (§4), the WebRTC cover, and a tagged spec usable with
// masquerade.
func BuiltinNames() []string {
	ents, _ := fs.ReadDir(builtinFS, "specs")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".json"))
	}
	sort.Strings(out)
	return out
}

// BuiltinJSON returns a built-in spec's JSON.
func BuiltinJSON(name string) ([]byte, error) {
	b, err := builtinFS.ReadFile("specs/" + name + ".json")
	if err != nil {
		return nil, fmt.Errorf("glamour: no built-in spec %q", name)
	}
	return b, nil
}

// Builtin compiles a built-in spec.
func Builtin(name string) (*Program, error) {
	b, err := BuiltinJSON(name)
	if err != nil {
		return nil, err
	}
	return CompileJSON(b, CompileOptions{})
}

// PreInitialJunk is the §4.1 spec, which lantern-box's pre_initial_junk:
// true is sugar for.
func PreInitialJunk() *Program {
	p, err := Builtin("pre-initial-junk")
	if err != nil {
		panic(err)
	}
	return p
}

// Explain describes a compiled program: its properties and the op list each
// stage compiled to, for `glamour explain` and review.
func (p *Program) Explain() string {
	var b strings.Builder
	fmt.Fprintf(&b, "name:        %s\n", p.name)
	fmt.Fprintf(&b, "hash:        %s\n", p.HashHex())
	fmt.Fprintf(&b, "class:       %s\n", p.class)
	if s, ok := p.Stock(); ok {
		fmt.Fprintf(&b, "stock obfs:  %s", s.Type)
		if s.Type == "gecko" {
			fmt.Fprintf(&b, " (min %d, max %d)", s.MinPacketSize, s.MaxPacketSize)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "outer:       %s\n", p.outer)
	fmt.Fprintf(&b, "level:       glamour_v1.%d\n", p.level)
	fmt.Fprintf(&b, "overhead:    %d bytes\n", p.overhead)
	fmt.Fprintf(&b, "masquerade:  %v\n", p.masq)
	h := p.Transport(true) // what is actually applied, spec overrides included
	pmtud := "PMTUD off unless DF"
	if h.DisablePathMTUDiscovery {
		pmtud = "PMTUD off even with DF"
	}
	fmt.Fprintf(&b, "quic:        initial packet size %d, %s\n", h.InitialPacketSize, pmtud)
	if tr := p.transport; tr != (Transport{}) {
		fmt.Fprintf(&b, "transport:   %s\n", transportString(tr))
	}
	for _, n := range p.notes {
		fmt.Fprintf(&b, "note:        %s\n", n)
	}
	for _, w := range p.warnings {
		fmt.Fprintf(&b, "warning:     %s\n", w)
	}
	trig := []string{"flow_start", "client_hello", "every_packets", "after_idle_ms", "periodic_ms"}
	for i, pr := range p.preludes {
		fmt.Fprintf(&b, "prelude[%d]:  on %s, %s × %s", i, trig[pr.trig], distString(pr.count), contentNames[pr.content])
		if pr.size != nil {
			fmt.Fprintf(&b, ", size %s", distString(pr.size))
		}
		if pr.gap != nil {
			fmt.Fprintf(&b, ", gap %s ms", distString(pr.gap))
		}
		b.WriteString("\n")
		if pr.tmpl != nil {
			writeOps(&b, pr.tmpl, "    ")
		}
	}
	if c := p.init; c != nil {
		b.WriteString("initial:     client Initials rewritten")
		if c.pieces != nil {
			fmt.Fprintf(&b, ", CRYPTO in %s pieces", distString(c.pieces))
		}
		if c.splitSNI {
			b.WriteString(", one cut inside the SNI")
		}
		if c.order != orderKeep {
			fmt.Fprintf(&b, ", order %s", []string{"keep", "reverse", "shuffle"}[c.order])
		}
		if c.ping != nil {
			fmt.Fprintf(&b, ", %s PINGs", distString(c.ping))
		}
		if c.offWidth != nil {
			fmt.Fprintf(&b, ", CRYPTO offsets as %s-byte varints (rounded up to 1, 2, 4 or 8)", distString(c.offWidth))
		}
		if c.lenWidth != nil {
			fmt.Fprintf(&b, ", CRYPTO lengths as %s-byte varints (rounded up to 1, 2, 4 or 8)", distString(c.lenWidth))
		}
		if c.padLead != nil {
			fmt.Fprintf(&b, ", %s PADDING bytes first", distString(c.padLead))
		}
		if c.padGap != nil {
			fmt.Fprintf(&b, ", %s PADDING bytes between frames", distString(c.padGap))
		}
		if c.reserved != 0 {
			fmt.Fprintf(&b, ", reserved bits %d", c.reserved)
		}
		if c.ackLargest != nil {
			fmt.Fprintf(&b, ", fake ACK of %s", distString(c.ackLargest))
		}
		for _, d := range c.decoys {
			what := "random"
			switch {
			case d.hello != nil:
				what = fmt.Sprintf("a %d-byte ClientHello", len(d.hello))
			case d.zero:
				what = "zero"
			}
			where := "first"
			if d.last {
				where = "last"
			}
			fmt.Fprintf(&b, ", decoy CRYPTO at %s (%s, %s)", distString(d.offset), what, where)
		}
		if c.maxGrowth > c.growth {
			fmt.Fprintf(&b, "; grows an Initial by at most %d bytes, %d of them reserved and the rest from PADDING\n", c.maxGrowth, c.growth)
		} else {
			fmt.Fprintf(&b, "; grows an Initial by at most %d bytes\n", c.growth)
		}
	}
	for _, r := range p.allRules() {
		if r.initial {
			fmt.Fprintf(&b, "rule[%d]:     %s; %s; grows the Initial by at most %d bytes\n", r.index, r.trigger(), stepsString(r.do), r.growth)
			continue
		}
		if r.dns {
			fmt.Fprintf(&b, "rule[%d]:     %s; %s; adds at most %d bytes and %d copies of the name, and one that would pass 512 bytes goes unshaped\n", r.index, r.trigger(), stepsString(r.do), r.growth, r.nameCopies)
			continue
		}
		fmt.Fprintf(&b, "rule[%d]:     %s; %s; at most %d injected, %d ms blocking\n", r.index, r.trigger(), stepsString(r.do), r.maxInjected, r.maxBlockMS)
	}
	for i, l := range p.layers {
		kind := "header"
		switch {
		case l.frag:
			kind = fmt.Sprintf("fragment (select byte %d & %#02x == %#02x, count %s)", p.frag.selByte, p.frag.selMask, p.frag.selEq, distString(p.frag.count))
		case l.pad != nil:
			kind = "pad"
		}
		if len(l.tail) > 0 {
			fmt.Fprintf(&b, "stage[%d]:    %s, %d header bytes and a %d–%d-byte tail", i, kind, l.hdrLen, l.tailMin, l.tailMax)
		} else {
			fmt.Fprintf(&b, "stage[%d]:    %s, %d header bytes", i, kind, l.hdrLen)
		}
		if l.pad != nil {
			where := "after header"
			if l.pad.atEnd {
				where = "after payload"
			}
			fmt.Fprintf(&b, ", pad to %s on the wire %s", distString(l.pad.size), where)
		}
		b.WriteString("\n")
		writeOps(&b, l, "    ")
	}
	if c := p.cipher; c != nil {
		name := []string{"aes-256-ctr", "blake2b256-xor", "chacha20"}[c.kind]
		if w := p.wire(); len(w.tail) > 0 {
			fmt.Fprintf(&b, "stage[%d]:    cipher %s over bytes after the outer header's %d bytes and %d–%d-byte tail", len(p.layers), name, w.hdrLen, w.tailMin, w.tailMax)
		} else {
			fmt.Fprintf(&b, "stage[%d]:    cipher %s over bytes after the %d-byte outer header", len(p.layers), name, w.hdrLen)
		}
		switch c.kind {
		case cipherAESCTR:
			fmt.Fprintf(&b, "; iv header bytes %v, %d-byte block counter, key pad %v", c.ivRanges, c.blockCounter, c.ivPadKey)
		case cipherBlake2bXor:
			fmt.Fprintf(&b, "; salt bytes [%d, %d)", c.saltOff, c.saltOff+c.saltLen)
		case cipherChaCha20:
			fmt.Fprintf(&b, "; nonce header bytes %v, key pad %v", c.nonceRanges, c.ivPadKey)
		}
		b.WriteString("\n")
	}
	if len(p.msgs) > 0 {
		b.WriteString("messages:   ")
		for _, m := range p.msgs {
			fmt.Fprintf(&b, " %s=%d", m.name, m.value)
			if m.payload {
				b.WriteString("(payload)")
			}
		}
		b.WriteString("\n")
		for on, rep := range p.hsReply {
			n := p.wire().hdrLen + p.wire().tailMax // a fixed-width tail with replies
			fmt.Fprintf(&b, "reply:       %s → %s (%d ≤ %d bytes)\n", p.msgs[on].name, p.msgs[rep].name, n, n)
		}
	}
	return b.String()
}

func writeOps(b *strings.Builder, l *layer, indent string) {
	for _, f := range l.fields {
		fmt.Fprintf(b, "%sbits %3d–%-3d %-14s %s", indent, f.bitOff, f.bitOff+f.bits-1, fieldKindNames[f.kind], f.name)
		writeOpDetail(b, l, &f)
	}
	if len(l.tail) > 0 {
		fmt.Fprintf(b, "%stail, %d–%d bytes, laid out per datagram:\n", indent, l.tailMin, l.tailMax)
		for _, f := range l.tail {
			fmt.Fprintf(b, "%s  %-14s %s", indent, fieldKindNames[f.kind], f.name)
			if f.kind == fRandom || f.kind == fConst {
				fmt.Fprintf(b, " (%d bytes)", f.bits/8)
			}
			writeOpDetail(b, l, &f)
		}
	}
}

// lenOfNames names a length field's of.
var lenOfNames = [...]string{lenPayload: "payload", lenPadding: "padding", lenDatagram: "datagram", lenRest: "rest"}

func writeOpDetail(b *strings.Builder, l *layer, f *field) {
	switch f.kind {
	case fConst:
		fmt.Fprintf(b, " = %d", f.value)
		if f.cmask != 0 {
			fmt.Fprintf(b, " in mask %#x", f.cmask)
		}
	case fHex:
		fmt.Fprintf(b, " = 0x%x", f.hex)
	case fChoice:
		var o []string
		for _, x := range f.opts {
			o = append(o, fmt.Sprintf("0x%x", x))
		}
		fmt.Fprintf(b, " one of %s", strings.Join(o, ", "))
	case fLength:
		fmt.Fprintf(b, " of %s", lenOfNames[f.lenOf])
		if f.varint {
			b.WriteString(" (varint)")
		}
	case fEcho, fEchoDelta:
		fmt.Fprintf(b, " of %s", l.fields[f.of].name)
	}
	if f.le {
		b.WriteString(" (le)")
	}
	b.WriteString("\n")
}

var contentNames = []string{"random", "hex", "template", "quic_invalid_initial", "dns_query", "stun_binding_request", "utp_syn"}

func distString(d *dist) string {
	switch d.kind {
	case distFixed:
		return fmt.Sprint(d.lo)
	case distUniform:
		return fmt.Sprintf("uniform[%d,%d]", d.lo, d.hi)
	case distChoice:
		return fmt.Sprintf("choice%v", d.vals)
	case distNormal:
		return fmt.Sprintf("normal(%g,%g)[%d,%d]", d.mean, d.sd, d.lo, d.hi)
	case distMatchNext:
		return "match_next"
	}
	return "?"
}

func transportString(t Transport) string {
	var parts []string
	add := func(format string, args ...any) { parts = append(parts, fmt.Sprintf(format, args...)) }
	if t.InitialPacketSize != 0 {
		add("initial_packet_size=%d", t.InitialPacketSize)
	}
	if t.DisablePathMTUDiscovery {
		add("pmtud=off")
	}
	if t.IdleTimeout != 0 {
		add("idle=%s", t.IdleTimeout)
	}
	if t.KeepAlivePeriod != 0 {
		add("keepalive=%s", t.KeepAlivePeriod)
	}
	if t.StreamReceiveWindow != 0 {
		add("stream_window=%d", t.StreamReceiveWindow)
	}
	if t.ConnectionReceiveWindow != 0 {
		add("conn_window=%d", t.ConnectionReceiveWindow)
	}
	if t.MaxConcurrentStreams != 0 {
		add("max_streams=%d", t.MaxConcurrentStreams)
	}
	if t.SendSet {
		add("up=%dMbps", t.SendBPS/bytesPerMbps)
	}
	if t.ReceiveSet {
		add("down=%dMbps", t.ReceiveBPS/bytesPerMbps)
	}
	if t.BBRProfile != "" {
		add("bbr=%s", t.BBRProfile)
	}
	if t.SNI != SNIKeep {
		add("sni=%s (pinned certificate)", sniModes[t.SNI])
	}
	if t.HopInterval != 0 {
		add("hop=%s", t.HopInterval)
		if t.HopIntervalMax != 0 {
			parts[len(parts)-1] += "–" + t.HopIntervalMax.String()
		}
	}
	if versions := t.Versions(); len(versions) > 0 {
		var vs []string
		for _, v := range versions {
			name, ok := map[uint32]string{quicVersion1: "v1", quicVersion2: "v2"}[v]
			if !ok {
				name = fmt.Sprintf("0x%08x", v)
			}
			vs = append(vs, name)
		}
		add("versions=%s", strings.Join(vs, ","))
	}
	if t.ClientPortMin != 0 {
		add("client_ports=%d–%d", t.ClientPortMin, t.ClientPortMax)
	}
	if v, set := t.ChromeParrot.Get(); set {
		add("chrome_parrot=%v", v)
	}
	if v, set := t.IgnoreClientBandwidth.Get(); set {
		add("server.ignore_client_bandwidth=%v", v)
	}
	if t.UDPTimeout != 0 {
		add("server.udp_timeout=%s", t.UDPTimeout)
	}
	return strings.Join(parts, ", ")
}
