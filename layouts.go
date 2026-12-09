package glamour

// Declared layouts of the built-in contents (§3.1) in the format language
// of fields.go. The builders in prelude.go write the bytes, which stay
// byte-exact per seed; a layout describes what every datagram a builder
// writes holds, and the compiler reads that, not the builder, to prove
// what the content's bits are (checkInjectsRefused). TestBuiltinLayouts
// parses each builder's output under its layout, so the two can't drift.
// STUN's and uTP's layouts are fixed; dns_query's and
// quic_invalid_initial's are built per rule from its parameters, and a
// dns_query with several names ends in a variable tail (a choice).

import (
	"bytes"
	"encoding/hex"
	"slices"
)

func u64(v uint64) *uint64 { return &v }

var builtinLayoutSpecs = map[uint8][]FieldSpec{
	// RFC 8489 §5: a Binding Request with no attributes.
	cSTUN: {
		{Name: "type", Bytes: 2, Kind: "const", Value: u64(0x0001)},
		{Name: "length", Bytes: 2, Kind: "const", Value: u64(0)},
		{Name: "cookie", Bytes: 4, Kind: "const", Value: u64(0x2112a442)},
		{Name: "txid_hi", Bytes: 8, Kind: "random"},
		{Name: "txid_lo", Bytes: 4, Kind: "random"},
	},
	// BEP 29: an ST_SYN, version 1.
	cUTPSyn: {
		{Name: "type", Bits: 4, Kind: "const", Value: u64(4)},
		{Name: "ver", Bits: 4, Kind: "const", Value: u64(1)},
		{Name: "extension", Bytes: 1, Kind: "const", Value: u64(0)},
		{Name: "connection_id", Bytes: 2, Kind: "random"},
		{Name: "timestamp", Bytes: 4, Kind: "timestamp", Unit: "us"},
		{Name: "timestamp_diff", Bytes: 4, Kind: "const", Value: u64(0)},
		{Name: "wnd_size", Bytes: 4, Kind: "const", Value: u64(1 << 20)},
		{Name: "seq_nr", Bytes: 2, Kind: "const", Value: u64(1)},
		{Name: "ack_nr", Bytes: 2, Kind: "const", Value: u64(0)},
	},
}

var builtinLayouts = func() map[uint8]*layer {
	m := map[uint8]*layer{}
	for c, fs := range builtinLayoutSpecs {
		var n int
		l, err := compileFields(fs, map[string]bool{}, &n, true)
		if err != nil {
			panic("glamour: builtin layout " + contentNames[c] + ": " + err.Error())
		}
		m[c] = l
	}
	return m
}()

// dnsHeader is RFC 1035 §4.1.1's header of a standard query, recursion
// desired, with one question.
var dnsHeader = []FieldSpec{
	{Name: "id", Bytes: 2, Kind: "random"},
	{Name: "flags", Bytes: 2, Kind: "const", Value: u64(0x0100)},
	{Name: "qdcount", Bytes: 2, Kind: "const", Value: u64(1)},
	{Name: "ancount", Bytes: 2, Kind: "const", Value: u64(0)},
	{Name: "nscount", Bytes: 2, Kind: "const", Value: u64(0)},
	{Name: "arcount", Bytes: 2, Kind: "const", Value: u64(0)},
}

// dnsLayout is a dns_query's: the header, then the question, whose name is
// one of names (already encoded) and whose class is IN.
func dnsLayout(names [][]byte, qtype uint16) []FieldSpec {
	fs := slices.Clone(dnsHeader)
	// Encoded names are prefix-free, as a choice's options must be, once
	// a name given twice is listed once.
	var opts []string
	for _, n := range names {
		if o := hex.EncodeToString(n); !slices.Contains(opts, o) {
			opts = append(opts, o)
		}
	}
	if len(opts) == 1 {
		fs = append(fs, FieldSpec{Name: "qname", Kind: "hex", Hex: opts[0]})
	} else {
		fs = append(fs, FieldSpec{Name: "qname", Kind: "choice", Options: opts})
	}
	return append(fs,
		FieldSpec{Name: "qtype", Bytes: 2, Kind: "const", Value: u64(uint64(qtype))},
		FieldSpec{Name: "qclass", Bytes: 2, Kind: "const", Value: u64(1)})
}

// invalidInitialLayout is a quic_invalid_initial's: RFC 9000 §17.2's long
// header with the type bits of an Initial, a version no server speaks,
// random connection IDs, no token and a Length of the rest; the payload
// after it is random.
func invalidInitialLayout(ver uint8, fixed uint32, dcid, scid int) []FieldSpec {
	first := uint64(0xc0)
	if ver == versionFixed && fixed == quicVersion2 {
		first = 0xd0
	}
	fs := []FieldSpec{{Name: "first", Bytes: 1, Kind: "const", Value: u64(first), Mask: u64(0xf0)}}
	switch ver {
	case versionFixed:
		fs = append(fs, FieldSpec{Name: "version", Bytes: 4, Kind: "const", Value: u64(uint64(fixed))})
	case versionReservedRandom:
		// RFC 9000 §15's reserved versions: each byte's low nibble is 0xa.
		fs = append(fs, FieldSpec{Name: "version", Bytes: 4, Kind: "const", Value: u64(0x0a0a0a0a), Mask: u64(0x0f0f0f0f)})
	case versionDraftRandom:
		fs = append(fs, FieldSpec{Name: "draft_prefix", Bytes: 3, Kind: "const", Value: u64(0xff0000)},
			FieldSpec{Name: "draft", Bytes: 1, Kind: "random"})
	}
	fs = append(fs, FieldSpec{Name: "dcid_len", Bytes: 1, Kind: "const", Value: u64(uint64(dcid))})
	if dcid > 0 {
		fs = append(fs, FieldSpec{Name: "dcid", Bytes: dcid, Kind: "random"})
	}
	fs = append(fs, FieldSpec{Name: "scid_len", Bytes: 1, Kind: "const", Value: u64(uint64(scid))})
	if scid > 0 {
		fs = append(fs, FieldSpec{Name: "scid", Bytes: scid, Kind: "random"})
	}
	return append(fs,
		FieldSpec{Name: "token_len", Bytes: 1, Kind: "const", Value: u64(0)},
		FieldSpec{Name: "length", Bytes: 2, Kind: "length", Of: "rest", Varint: true})
}

// compileLayout compiles a built-in content's layout.
func compileLayout(fs []FieldSpec) (*layer, error) {
	var n int
	return compileFields(fs, map[string]bool{}, &n, true)
}

// layout is the declared layout of the content: a template's own fields,
// or a built-in content's, or nil for random and hex content.
func (pr *prelude) layout() *layer {
	switch {
	case pr.content == cTemplate:
		return pr.tmpl
	case pr.lay != nil:
		return pr.lay
	}
	return builtinLayouts[pr.content]
}

// matches reports whether d parses under the layout: each const holds its
// value in the bits its mask fixes, each hex its bytes, each length its
// value, and the tail one of each choice's options. Random, timestamp and
// tag fields aren't checked.
func (l *layer) matches(d []byte) bool {
	return l.prefixMatches(d) && l.tailMatches(d, l.hdrLen)
}

// prefixMatches checks the fixed prefix alone, in O(fields).
func (l *layer) prefixMatches(d []byte) bool {
	if len(d) < l.hdrLen {
		return false
	}
	for i := range l.fields {
		f := &l.fields[i]
		switch f.kind {
		case fConst:
			if getField(d, f)&f.fixedMask() != f.value {
				return false
			}
		case fHex:
			if !bytes.Equal(d[f.byteOff():f.byteOff()+len(f.hex)], f.hex) {
				return false
			}
		case fLength:
			if l.legacyLength(f) {
				if getField(d, f) != lengthValue(f, len(d))&f.mask() {
					return false
				}
				continue
			}
			// A length this field can't hold never matches its truncation.
			v, ok := f.lengthAt(len(d))
			if !ok || getField(d, f) != f.encodeLen(v) {
				return false
			}
		}
	}
	return true
}

// tailEnd reads the tail from byte at and returns where it ends. A
// choice's options are prefix-free (compileFields), so at most one reads at
// an offset and a single cursor suffices: O(fields × options × option
// length), never backtracking, on any input.
func (l *layer) tailEnd(d []byte, at int) (int, bool) {
	for i := range l.tail {
		f := &l.tail[i]
		var b []byte
		switch f.kind {
		case fChoice:
			for _, o := range f.opts {
				if at+len(o) <= len(d) && bytes.Equal(d[at:at+len(o)], o) {
					b = o
					break
				}
			}
			if b == nil {
				return 0, false
			}
		case fHex:
			b = f.hex
			if at+len(b) > len(d) || !bytes.Equal(d[at:at+len(b)], b) {
				return 0, false
			}
		default:
			n := f.bits / 8
			if at+n > len(d) || f.kind == fConst && beUint(d[at:at+n])&f.fixedMask() != f.value {
				return 0, false
			}
			at += n
			continue
		}
		at += len(b)
	}
	return at, true
}

// tailMatches reports whether the tail reads from byte at.
func (l *layer) tailMatches(d []byte, at int) bool {
	_, ok := l.tailEnd(d, at)
	return ok
}

// firstBit reports which values a datagram's first bit can take under the
// layout: its prefix's first field, or, with no prefix, the tail's first,
// whose choice options each give theirs.
func (l *layer) firstBit() (can [2]bool) {
	if l.hdrLen > 0 {
		if v, ok := constBit(l, 0); ok {
			can[b2i(v)] = true
			return can
		}
		return [2]bool{true, true} // random, a DNS transaction ID
	}
	if len(l.tail) > 0 {
		switch f := &l.tail[0]; f.kind {
		case fChoice:
			for _, o := range f.opts {
				can[o[0]>>7] = true
			}
			return can
		case fHex:
			can[f.hex[0]>>7] = true
			return can
		case fConst:
			if top := uint64(1) << (f.bits - 1); f.fixedMask()&top != 0 {
				can[b2i(f.value&top != 0)] = true
				return can
			}
		}
	}
	return [2]bool{true, true}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// knownBits marks in ones and zeros, over their length, the bits every
// datagram under the layout has: its prefix's, and its tail's as far as the
// tail's offsets are fixed, which a choice of options of different lengths
// ends.
func (l *layer) knownBits(ones, zeros []byte) {
	n := len(ones)
	for b := 0; b < min(l.hdrLen, n)*8; b++ {
		if v, ok := constBit(l, b); ok {
			m := byte(0x80) >> (b % 8)
			if v {
				ones[b/8] |= m
			} else {
				zeros[b/8] |= m
			}
		}
	}
	setBytes := func(at int, b []byte, mask []byte) {
		for i, v := range b {
			if at+i >= n {
				return
			}
			m := byte(0xff)
			if mask != nil {
				m = mask[i]
			}
			ones[at+i] |= v & m
			zeros[at+i] |= ^v & m
		}
	}
	at := l.hdrLen
	for i := range l.tail {
		f := &l.tail[i]
		switch f.kind {
		case fChoice:
			if len(f.opts) == 1 {
				setBytes(at, f.opts[0], nil)
			}
			for _, o := range f.opts[1:] {
				if len(o) != len(f.opts[0]) {
					return
				}
			}
			at += len(f.opts[0])
		case fHex:
			setBytes(at, f.hex, nil)
			at += len(f.hex)
		case fConst:
			k := f.bits / 8
			v, m := make([]byte, k), make([]byte, k)
			putBE(v, f.value)
			putBE(m, f.fixedMask())
			setBytes(at, v, m)
			at += k
		default:
			at += f.bits / 8
		}
	}
}
