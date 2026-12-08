package glamour

// Declared layouts of the built-in contents (§3.1) in the format language
// of fields.go. The builders in prelude.go write the bytes, which stay
// byte-exact per seed; a layout describes what every datagram a builder
// writes holds, and the compiler reads that, not the builder, to prove
// what the content's bits are (checkInjectsRefused). TestBuiltinLayouts
// parses each builder's output under its layout, so the two can't drift.
// A layout covers the fixed prefix only: DNS's question section is a
// variable tail.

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
	// RFC 1035 §4.1.1: a standard query, recursion desired, one question.
	cDNS: {
		{Name: "id", Bytes: 2, Kind: "random"},
		{Name: "flags", Bytes: 2, Kind: "const", Value: u64(0x0100)},
		{Name: "qdcount", Bytes: 2, Kind: "const", Value: u64(1)},
		{Name: "ancount", Bytes: 2, Kind: "const", Value: u64(0)},
		{Name: "nscount", Bytes: 2, Kind: "const", Value: u64(0)},
		{Name: "arcount", Bytes: 2, Kind: "const", Value: u64(0)},
	},
}

var builtinLayouts = func() map[uint8]*layer {
	m := map[uint8]*layer{}
	for c, fs := range builtinLayoutSpecs {
		var n int
		l, err := compileFields(fs, map[string]bool{}, &n)
		if err != nil {
			panic("glamour: builtin layout " + contentNames[c] + ": " + err.Error())
		}
		m[c] = l
	}
	return m
}()

// layout is the declared layout of the content's fixed prefix: a
// template's own fields, or a built-in content's, or nil.
func (pr *prelude) layout() *layer {
	if pr.content == cTemplate {
		return pr.tmpl
	}
	return builtinLayouts[pr.content]
}
