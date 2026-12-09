package glamour

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// stubQuery is the query a stub resolver writes: one question, RD set, and
// with opt an EDNS0 OPT record of UDP size 1232.
func stubQuery(id uint16, name string, qtype uint16, opt bool) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	q, _ := encodeQName(name)
	b = append(b, q...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1)
	if opt {
		b[11] = 1
		b = append(b, 0, 0, dnsTypeOPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	return b
}

func dnsSpec(steps string) string {
	return `{"shaping":1,"rules":[{"on":` + "{" + dnsOut + "}" + `,"do":[` + steps + `]}]}`
}

func shaperFor(t testing.TB, spec string, seed byte) *DNSShaper {
	t.Helper()
	p := compileSpec(t, spec)
	var s [32]byte
	s[0] = seed
	sh, err := p.NewDNSShaper(Env{Seed: &s})
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

// decodedQuestions reads a message's questions, following pointers.
func decodedQuestions(t testing.TB, m []byte) (names []string, types, classes []uint16) {
	t.Helper()
	off := dnsHeaderLen
	for range int(binary.BigEndian.Uint16(m[4:])) {
		n, next, ok := readDNSName(m, off)
		if !ok || next+4 > len(m) {
			t.Fatalf("question at %d doesn't read: %x", off, m)
		}
		names = append(names, string(n))
		types = append(types, binary.BigEndian.Uint16(m[next:]))
		classes = append(classes, binary.BigEndian.Uint16(m[next+2:]))
		off = next + 4
	}
	return
}

// Parsing a stub query and writing it again changes nothing.
func TestDNSQueryRoundTrip(t *testing.T) {
	for _, opt := range []bool{false, true} {
		in := stubQuery(0x1234, "client-cdn4.hola.org", 1, opt)
		q, ok := parseDNSQuery(in)
		if !ok {
			t.Fatal("a stub query didn't parse")
		}
		if out := q.write(); !bytes.Equal(out, in) {
			t.Fatalf("opt %v: wrote %x, want %x", opt, out, in)
		}
	}
	// What isn't a stub query is left alone.
	resp := stubQuery(1, "a.example", 1, false)
	resp[2] |= 0x80
	two := stubQuery(1, "a.example", 1, false)
	two[5] = 2
	trailing := append(stubQuery(1, "a.example", 1, false), 0)
	compressed := stubQuery(1, "a.example", 1, false)
	compressed[12] = 0xc0
	for name, b := range map[string][]byte{"response": resp, "two questions": two, "trailing": trailing, "compressed": compressed, "short": {1, 2, 3}} {
		if _, ok := parseDNSQuery(b); ok {
			t.Errorf("%s parsed as a stub query", name)
		}
	}
}

// Each action writes what it says, and the first question still asks the
// query's own question, whatever its encoding.
func TestDNSActions(t *testing.T) {
	in := stubQuery(0xbeef, "maps.google.sm", 1, false)
	own, _ := encodeQName("maps.google.sm")
	for _, c := range []struct {
		name, steps string
		check       func(t *testing.T, m []byte, names []string, types, classes []uint16)
	}{
		{"case", `{"encode":{"field":"question.name","case":"random"}}`, func(t *testing.T, m []byte, names []string, _, _ []uint16) {
			if !bytes.Equal(lowerLabels([]byte(names[0])), own) || len(m) != len(in) {
				t.Fatalf("name %x", names[0])
			}
		}},
		{"pointer question", `{"insert":{"record":"question","copy":"pointer","type":255}}`, func(t *testing.T, m []byte, names []string, types, _ []uint16) {
			if len(names) != 2 || names[1] != names[0] || types[1] != 255 || m[len(in)] != 0xc0 || m[len(in)+1] != 12 {
				t.Fatalf("questions %q types %v, %x", names, types, m)
			}
		}},
		{"labels question", `{"insert":{"record":"question","copy":"labels","class":3,"count":2}}`, func(t *testing.T, _ []byte, names []string, _, classes []uint16) {
			if len(names) != 3 || names[2] != names[0] || classes[1] != 3 || classes[2] != 3 {
				t.Fatalf("questions %q classes %v", names, classes)
			}
		}},
		{"decoy question", `{"insert":{"record":"question","name":"example.com"}}`, func(t *testing.T, _ []byte, names []string, _, _ []uint16) {
			dec, _ := encodeQName("example.com")
			if len(names) != 2 || names[1] != string(dec) {
				t.Fatalf("questions %q", names)
			}
		}},
		{"chain", `{"encode":{"field":"question.name","chain":5}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			if m[12] != 0xc0 || hops(m, 12) != 5 {
				t.Fatalf("%d hops: %x", hops(m, 12), m)
			}
		}},
		{"chain via answer", `{"encode":{"field":"question.name","chain":12,"via":"answer"}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			// The question points at the answer's name, which starts
			// the 12-pointer chain.
			if binary.BigEndian.Uint16(m[6:]) != 1 || hops(m, 12) != 13 {
				t.Fatalf("ancount %d, %d hops", binary.BigEndian.Uint16(m[6:]), hops(m, 12))
			}
		}},
		{"via, then a chain without", `{"encode":{"field":"question.name","chain":3,"via":"answer"}},{"encode":{"field":"question.name","chain":2}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			// The last chain step decides: no answer record, two hops.
			if binary.BigEndian.Uint16(m[6:]) != 0 || hops(m, 12) != 2 {
				t.Fatalf("ancount %d, %d hops", binary.BigEndian.Uint16(m[6:]), hops(m, 12))
			}
		}},
		{"chain then case", `{"encode":{"field":"question.name","chain":2}},{"encode":{"field":"question.name","case":"random"}}`, func(t *testing.T, _ []byte, names []string, _, _ []uint16) {
			if !bytes.Equal(lowerLabels([]byte(names[0])), own) {
				t.Fatal("the chained name lost its labels")
			}
		}},
		{"opt", `{"insert":{"record":"opt","udp_size":4096,"version":1,"do":true,"options":[{"code":10,"size":8},{"code":12}]}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			at := len(in)
			if binary.BigEndian.Uint16(m[10:]) != 1 || m[at] != 0 || binary.BigEndian.Uint16(m[at+1:]) != dnsTypeOPT ||
				binary.BigEndian.Uint16(m[at+3:]) != 4096 || m[at+6] != 1 || m[at+7]&0x80 == 0 || binary.BigEndian.Uint16(m[at+9:]) != 12+4 {
				t.Fatalf("opt %x", m[at:])
			}
		}},
		{"tamper", `{"tamper":{"field":"header.flags","op":"or","value":560}},{"tamper":{"field":"header.qdcount","value":3}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			if binary.BigEndian.Uint16(m[2:]) != 0x0100|560 || binary.BigEndian.Uint16(m[4:]) != 3 || binary.BigEndian.Uint16(m) != 0xbeef {
				t.Fatalf("header %x", m[:12])
			}
		}},
		{"trail", `{"pad":{"trail":7}}`, func(t *testing.T, m []byte, _ []string, _, _ []uint16) {
			if len(m) != len(in)+7 || !bytes.Equal(m[:len(in)], in) {
				t.Fatalf("%x", m)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := shaperFor(t, dnsSpec(c.steps), 1).Shape(in)
			if bytes.Equal(m, in) && c.name != "case" {
				t.Fatal("unchanged")
			}
			// Decode with the real counts, before a tamper's.
			cnt := append([]byte(nil), m...)
			if c.name == "tamper" {
				binary.BigEndian.PutUint16(cnt[4:], 1)
			}
			names, types, classes := decodedQuestions(t, cnt)
			if !bytes.Equal(lowerLabels([]byte(names[0])), own) || types[0] != 1 || classes[0] != 1 {
				t.Fatalf("the first question is %x %d %d", names[0], types[0], classes[0])
			}
			c.check(t, m, names, types, classes)
		})
	}
}

// hops counts the pointers a name at off follows to its labels.
func hops(m []byte, off int) int {
	n := 0
	for n < 64 && m[off]&0xc0 == 0xc0 {
		off = int(binary.BigEndian.Uint16(m[off:]) & 0x3fff)
		n++
	}
	return n
}

// Case draws vary: over many queries, some letters come out upper case.
func TestDNSCaseVaries(t *testing.T) {
	sh := shaperFor(t, dnsSpec(`{"encode":{"field":"question.name","case":"random"}}`), 2)
	in := stubQuery(1, "abcdefgh.example", 1, false)
	seen := map[string]bool{}
	for range 20 {
		seen[string(sh.Shape(in))] = true
	}
	if len(seen) < 10 {
		t.Fatalf("%d distinct cases in 20 draws", len(seen))
	}
}

// The shaper leaves alone what it can't or shouldn't shape: no rules, a
// query that isn't a stub's, a result over 512 bytes, a p that fails.
func TestDNSShaperPassesThrough(t *testing.T) {
	in := stubQuery(7, "a.example", 1, true)
	none := compileSpec(t, `{"shaping":1}`)
	sh, _ := none.NewDNSShaper(Env{})
	if !bytes.Equal(sh.Shape(in), in) || none.HasDNSRules() {
		t.Fatal("no rules changed a query")
	}
	busy := shaperFor(t, dnsSpec(`{"pad":{"trail":64}}`), 1)
	if bytes.Equal(busy.Shape(in), in) {
		t.Fatal("trail didn't apply")
	}
	if junk := []byte{1, 2, 3}; !bytes.Equal(busy.Shape(junk), junk) {
		t.Fatal("changed a non-query")
	}
	// A long name copied twice, with options and a trail, passes 512.
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 50) + ".example"
	big := shaperFor(t, dnsSpec(`{"insert":{"record":"question","copy":"labels","count":2}},{"insert":{"record":"opt","options":[{"code":1,"size":64},{"code":2,"size":64}]}},{"pad":{"trail":64}}`), 1)
	in = stubQuery(7, long, 1, false)
	if !bytes.Equal(big.Shape(in), in) {
		t.Fatal("a query over 512 bytes was sent shaped")
	}
	never := shaperFor(t, `{"shaping":1,"rules":[{"on":{`+dnsOut+`,"p":0},"do":[{"pad":{"trail":4}}]}]}`, 1)
	if !bytes.Equal(never.Shape(in), in) {
		t.Fatal("p 0 fired")
	}
}

// A response matches the query it answers, whatever case or questions the
// resolver echoes, and no other.
func TestDNSResponseMatches(t *testing.T) {
	query := stubQuery(0x4242, "maps.google.sm", 1, false)
	resp := func(edit func([]byte) []byte) []byte {
		r := append([]byte(nil), query...)
		r[2] |= 0x80
		return edit(r)
	}
	same := func(r []byte) []byte { return r }
	upper := func(r []byte) []byte {
		r[13] -= 0x20 // 'm' → 'M'
		return r
	}
	extra := func(r []byte) []byte {
		// A decoy question first, then the query's as a pointer.
		dec, _ := encodeQName("example.com")
		out := append(append([]byte(nil), r[:12]...), dec...)
		out = append(out, 0, 1, 0, 1, 0xc0, 0)
		binary.BigEndian.PutUint16(out[len(out)-2:], 0xc000|uint16(len(out)+4))
		out = append(out, 0, 1, 0, 1)
		out = append(out, r[12:len(r)-4]...)
		binary.BigEndian.PutUint16(out[4:], 2)
		return out
	}
	noQuestions := func(r []byte) []byte { r[5] = 0; return r[:12] }
	// A query that isn't a stub's, which Shape passes through, is paired
	// by ID and QR alone.
	two := stubQuery(0x4343, "a.example", 1, false)
	two[5] = 2
	r2 := append([]byte(nil), two...)
	r2[2] |= 0x80
	if !DNSResponseMatches(two, r2) {
		t.Error("a non-stub query's response didn't pair")
	}
	r2[1] ^= 1
	if DNSResponseMatches(two, r2) {
		t.Error("another ID paired with a non-stub query")
	}
	for name, c := range map[string]struct {
		edit func([]byte) []byte
		want bool
	}{
		"echo": {same, true}, "0x20 echo": {upper, true}, "extra question": {extra, true}, "no questions": {noQuestions, true},
		"another id":     {func(r []byte) []byte { r[0] ^= 1; return r }, false},
		"not a reply":    {func(r []byte) []byte { r[2] &^= 0x80; return r }, false},
		"another type":   {func(r []byte) []byte { r[len(r)-3] = 28; return r }, false},
		"another name":   {func(r []byte) []byte { r[14] = 'x'; return r }, false},
		"a pointer loop": {func(r []byte) []byte { r[12], r[13] = 0xc0, 12; return r }, false},
		"truncated":      {func(r []byte) []byte { return r[:15] }, false},
	} {
		start := time.Now()
		if got := DNSResponseMatches(query, resp(c.edit)); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		// A hostile loop is refused at once: the matcher follows at most
		// 32 pointers.
		if el := time.Since(start); el > 50*time.Millisecond {
			t.Errorf("%s: took %v", name, el)
		}
	}
}

// What a dns.query rule refuses.
func TestDNSCompileErrors(t *testing.T) {
	for spec, want := range map[string]string{
		dnsSpec(`{"drop":{}}`):                                                          "dns.query takes",
		dnsSpec(`{"insert":{"frame":"ping"}}`):                                          "quic.initial's",
		dnsSpec(`{"insert":{"record":"answer"}}`):                                       "question or opt",
		dnsSpec(`{"insert":{"record":"question"}}`):                                     "copy (pointer or labels) or name",
		dnsSpec(`{"insert":{"record":"question","copy":"pointer","name":"a.example"}}`): "not both",
		dnsSpec(`{"insert":{"record":"question","copy":"pointer","udp_size":512}}`):     "belong to an opt record",
		dnsSpec(`{"insert":{"record":"opt","copy":"pointer"}}`):                         "belong to a question",
		dnsSpec(`{"encode":{"field":"question.name"}}`):                                 "case or chain",
		dnsSpec(`{"encode":{"field":"question.name","case":"random","chain":2}}`):       "one per step",
		dnsSpec(`{"encode":{"field":"question.name","case":"random","via":"answer"}}`):  "via goes with chain",
		dnsSpec(`{"encode":{"field":"question.name","chain":17}}`):                      "1–16",
		dnsSpec(`{"tamper":{"field":"header.id","value":1}}`):                           "the ID is never changed",
		dnsSpec(`{"pad":{"lead":4}}`):                                                   "takes trail",
		dnsSpec(`{"insert":{"record":"question","copy":"labels","count":3}}`):           "copies of the name",
		dnsSpec(`{"insert":{"record":"opt","options":[{"code":1,"size":64},{"code":2,"size":64},{"code":3,"size":64},{"code":4,"size":64}]}}`): "over the cap of 240",
		`{"shaping":1,"rules":[{"on":{` + dnsOut + `,"where":{"nth":1}},"do":[]}]}`:                                                            "dir and p only",
	} {
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\n got %v, want %q", spec, err, want)
		}
	}
	if p := compileSpec(t, dnsSpec(`{"pad":{"trail":4}}`)); p.Level() != levelDNS || !p.HasDNSRules() {
		t.Fatalf("level %d", p.Level())
	}
	e := compileSpec(t, dnsSpec(`{"pad":{"trail":4}},{"insert":{"record":"question","copy":"labels"}}`)).Explain()
	if !strings.Contains(e, "adds at most 8 bytes and 1 copies of the name") || strings.Contains(e, "injected") {
		t.Fatalf("explain:\n%s", e)
	}
	// quic.initial actions refuse dns.query's keys beside their own,
	// which they would ignore while an older client's parser refuses them.
	for step, want := range map[string]string{
		`{"pad":{"lead":4,"trail":4}}`:                                             "trail is dns.query's",
		`{"insert":{"frame":"ping","record":"opt","udp_size":4096}}`:               "are dns.query's",
		`{"insert":{"frame":"ping","name":"a.example"}}`:                           "are dns.query's",
		`{"encode":{"field":"crypto.length","width":2,"chain":3,"case":"random"}}`: "are dns.query's",
		`{"encode":{"field":"crypto.length","width":2,"via":"answer"}}`:            "are dns.query's",
	} {
		_, err := CompileJSON([]byte(`{"shaping":1,"rules":[{"on":{`+iniOut+`},"do":[`+step+`]}]}`), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("quic.initial %s: %v", step, err)
		}
	}
}

var dnsFuzzSpecs = []string{
	dnsSpec(`{"encode":{"field":"question.name","case":"random"}},{"insert":{"record":"question","copy":"pointer","type":255}}`),
	dnsSpec(`{"encode":{"field":"question.name","chain":{"uniform":[1,16]},"via":"answer"}},{"insert":{"record":"opt","options":[{"code":10,"size":8}]}},{"pad":{"trail":{"uniform":[1,8]}}}`),
	dnsSpec(`{"choose":[{"weight":1,"do":[{"insert":{"record":"question","copy":"labels","class":3}}]},{"weight":1,"do":[{"tamper":{"field":"header.flags","op":"xor","value":{"uniform":[0,65535]}}}]}]}`),
}

// FuzzDNSShape: any query, through any of these specs, never panics, and a
// shaped one still asks its question first.
func FuzzDNSShape(f *testing.F) {
	f.Add(uint8(0), stubQuery(1, "a.example", 1, false))
	f.Add(uint8(1), stubQuery(2, "client-cdn4.hola.org", 28, true))
	f.Add(uint8(2), []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	var shapers []*DNSShaper
	for i, s := range dnsFuzzSpecs {
		shapers = append(shapers, shaperFor(f, s, byte(i)))
	}
	f.Fuzz(func(t *testing.T, which uint8, query []byte) {
		sh := shapers[int(which)%len(shapers)]
		out := sh.Shape(query)
		if bytes.Equal(out, query) {
			return
		}
		q, ok := parseDNSQuery(query)
		if !ok || len(out) > capDNSMessage || binary.BigEndian.Uint16(out) != q.id {
			t.Fatalf("shaped a non-query or overran: %x → %x", query, out)
		}
		name, next, ok := readDNSName(out, dnsHeaderLen)
		if !ok || !bytes.Equal(lowerLabels(name), lowerLabels(q.qname)) || binary.BigEndian.Uint16(out[next:]) != q.qs[0].qtype {
			t.Fatalf("the first question changed: %x → %x", query, out)
		}
	})
}

// FuzzDNSResponseMatches: any response, against any query, never panics.
func FuzzDNSResponseMatches(f *testing.F) {
	q := stubQuery(9, "a.example", 1, false)
	r := append([]byte(nil), q...)
	r[2] |= 0x80
	f.Add(q, r)
	f.Add(q, []byte{0, 9, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12})
	f.Fuzz(func(t *testing.T, query, resp []byte) {
		DNSResponseMatches(query, resp)
	})
}
