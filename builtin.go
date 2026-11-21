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
	h := p.QUICHints(false)
	fmt.Fprintf(&b, "quic hints:  initial packet size %d, PMTUD off unless DF\n", h.InitialPacketSize)
	for _, w := range p.warnings {
		fmt.Fprintf(&b, "warning:     %s\n", w)
	}
	trig := []string{"flow_start", "client_hello", "every_packets", "after_idle_ms", "periodic_ms"}
	content := []string{"random", "hex", "template", "quic_invalid_initial", "dns_query", "stun_binding_request", "utp_syn"}
	for i, pr := range p.preludes {
		fmt.Fprintf(&b, "prelude[%d]:  on %s, %s × %s", i, trig[pr.trig], distString(pr.count), content[pr.content])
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
	for i, l := range p.layers {
		kind := "header"
		switch {
		case l.frag:
			kind = fmt.Sprintf("fragment (select byte %d & %#02x == %#02x, count %s)", p.frag.selByte, p.frag.selMask, p.frag.selEq, distString(p.frag.count))
		case l.pad != nil:
			kind = "pad"
		}
		fmt.Fprintf(&b, "stage[%d]:    %s, %d header bytes", i, kind, l.hdrLen)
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
		fmt.Fprintf(&b, "stage[%d]:    cipher %s over bytes after the %d-byte outer header", len(p.layers), name, p.wire().hdrLen)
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
			fmt.Fprintf(&b, "reply:       %s → %s (%d ≤ %d bytes)\n", p.msgs[on].name, p.msgs[rep].name, p.wire().hdrLen, p.wire().hdrLen)
		}
	}
	return b.String()
}

func writeOps(b *strings.Builder, l *layer, indent string) {
	for _, f := range l.fields {
		fmt.Fprintf(b, "%sbits %3d–%-3d %-14s %s", indent, f.bitOff, f.bitOff+f.bits-1, fieldKindNames[f.kind], f.name)
		switch f.kind {
		case fConst:
			fmt.Fprintf(b, " = %d", f.value)
		case fLength:
			fmt.Fprintf(b, " of %s", []string{"payload", "padding", "datagram"}[f.lenOf])
		case fEcho, fEchoDelta:
			fmt.Fprintf(b, " of %s", l.fields[f.of].name)
		}
		if f.le {
			b.WriteString(" (le)")
		}
		b.WriteString("\n")
	}
}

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
