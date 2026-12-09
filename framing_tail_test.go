package glamour

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

// quicLikeFraming's outermost header reads as a QUIC long header: a masked
// first byte, version 1, a 9-byte connection ID, a varint Length of the
// rest, then a tag and a tail that varies per datagram, with the payload
// encrypted after it. It fits the 32-byte overhead cap.
const quicLikeFraming = `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"framing-tail"},
  "framing":{"stages":[
    {"header":[
      {"name":"first","bytes":1,"kind":"const","value":192,"mask":240},
      {"name":"version","bytes":4,"kind":"const","value":1},
      {"name":"dcid","bytes":9,"kind":"random"},
      {"name":"pn","bytes":4,"kind":"counter","start":"random"},
      {"name":"len","bytes":2,"kind":"length","of":"rest","varint":true},
      {"name":"tag","bytes":8,"kind":"tag"},
      {"name":"pre","kind":"choice","options":["0xaa","0xbbbb"]},
      {"name":"sep","kind":"hex","hex":"0x00"}]},
    {"cipher":"chacha20","nonce":["pn"]}]}}`

const quicLikePrefix = 1 + 4 + 9 + 4 + 2 + 8 // 28
const quicLikeRestFrom = quicLikePrefix - 8  // the Length's end

// A framing whose outermost header has glamour_v1.6's elements and a tail
// round-trips, at level 7, with the shape its header declares.
func TestFramingTailRoundTrip(t *testing.T) {
	p := compileSpec(t, quicLikeFraming)
	if p.Level() != levelFramingTail {
		t.Fatalf("level %d, want %d", p.Level(), levelFramingTail)
	}
	if e := p.Explain(); !strings.Contains(e, "len of rest (varint)") || !strings.Contains(e, "one of 0xaa, 0xbbbb") || !strings.Contains(e, "in mask 0xf0") {
		t.Fatalf("explain misses the tail's elements:\n%s", e)
	}
	if p.MaxOverhead() != quicLikePrefix+2+1 {
		t.Fatalf("overhead %d, want the prefix and the longest tail, %d", p.MaxOverhead(), quicLikePrefix+3)
	}
	pr := newPair(t, p)
	tails := map[int]bool{}
	for round := 0; round < 20; round++ {
		for _, pkt := range testPackets() {
			pr.clk.advance(1e6)
			got, dgs := pr.send(t, pkt)
			if len(got) != 1 || !bytes.Equal(got[0], pkt) {
				t.Fatalf("round trip of %d bytes: %d payloads", len(pkt), len(got))
			}
			d := dgs[0].B
			n := len(d)
			if d[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(d[1:]) != 1 {
				t.Fatalf("header %x", d[:5])
			}
			if v := binary.BigEndian.Uint16(d[18:]); v>>14 != 1 || int(v&0x3fff) != n-quicLikeRestFrom {
				t.Fatalf("Length %#04x in %d bytes", v, n)
			}
			tl := n - len(pkt) - quicLikePrefix
			tails[tl] = true
			tail := d[quicLikePrefix : quicLikePrefix+tl]
			pre := tl - 1
			if pre < 1 || pre > 2 || !bytes.Equal(tail[:pre], bytes.Repeat([]byte{[]byte{0xaa, 0xbb}[pre-1]}, pre)) || tail[pre] != 0 {
				t.Fatalf("tail %x", tail)
			}
			if back := pr.reverse(t, pkt); len(back) != 1 || !bytes.Equal(back[0], pkt) {
				t.Fatalf("reverse round trip of %d bytes", len(pkt))
			}
		}
	}
	if len(tails) != 2 {
		t.Fatalf("tail lengths %v, want one per option", tails)
	}
}

// The server reads the prefix, then the tag, then the tail: a datagram whose
// tail is wrong is dropped even when re-signed, and one with a bad tag never
// reaches the tail.
func TestFramingTailParse(t *testing.T) {
	p := compileSpec(t, quicLikeFraming)
	pr := newPair(t, p)
	_, dgs := pr.send(t, shortHeader(100, 1))
	good := dgs[0].B
	k, _ := p.deriveKeys(testKey)
	var dec decoded
	var sc scratch
	try := func(d []byte) uint8 {
		return (&codec{p: p, k: k}).parse(append([]byte(nil), d...), &dec, &sc)
	}
	if r := try(good); r != dropNone {
		t.Fatalf("a good datagram: %d", r)
	}
	bad := append([]byte(nil), good...)
	bad[quicLikePrefix] = 0xdd // no option begins so
	// Unsigned, it fails the tag, which comes first: a forger never
	// reaches the tail's scan.
	if r := try(bad); r != dropTag {
		t.Fatalf("an unsigned wrong tail: %d, want the tag's drop", r)
	}
	writeTag(bad, &p.wire().fields[p.wire().tagField], k)
	if r := try(bad); r != dropMalformed {
		t.Fatalf("a re-signed wrong tail: %d", r)
	}
	bad[3] ^= 1 // the version, before the tag
	if r := try(bad); r != dropMalformed {
		t.Fatalf("a wrong version: %d", r)
	}
	bad = append([]byte(nil), good...)
	bad[len(bad)-1] ^= 1
	if r := try(bad); r != dropTag {
		t.Fatalf("a changed payload: %d", r)
	}
	// A Length that disagrees with the datagram.
	bad = append(append([]byte(nil), good...), 0)
	writeTag(bad, &p.wire().fields[p.wire().tagField], k)
	if r := try(bad); r != dropMalformed {
		t.Fatalf("a wrong Length: %d", r)
	}
}

// What a framing header with a tail may not do.
func TestFramingTailErrors(t *testing.T) {
	hdr := func(fields string) string {
		return `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"e"},"framing":{"stages":[{"header":[` + fields + `]}]}}`
	}
	for spec, want := range map[string]string{
		// An echo can't refer to a field after a choice.
		hdr(`{"name":"m","bytes":1,"kind":"const","value":1},{"name":"e","bytes":2,"kind":"echo","of":"c"},{"name":"c","kind":"choice","options":["0x01","0x02"]}`): "follows a choice",
		// A padding length is plain.
		hdr(`{"name":"p","bytes":2,"kind":"length","of":"padding","varint":true}`): "padding length is plain",
		// A length the shortest datagram would make negative.
		hdr(`{"name":"l","bytes":2,"kind":"length","of":"datagram","varint":true,"adjust":-100},{"name":"c","kind":"choice","options":["0x01","0x0203"]}`): "shortest datagram",
		// A varint that can't hold a wire-sized datagram.
		hdr(`{"name":"l","bytes":1,"kind":"length","of":"datagram","varint":true}`): "too narrow",
		// Replies with a tail that varies could amplify.
		`{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"e"},"framing":{"stages":[{"header":[
		  {"name":"type","bytes":1,"kind":"message"},{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0x01","0x0203"]}],
		  "messages":{"data":{"value":1,"payload":true},"ping":{"value":2,"payload":false},"pong":{"value":3,"payload":false}},
		  "handshake":{"responder":[{"on":"ping","reply":"pong"}]}}]}}`: "share a length",
	} {
		_, err := CompileJSON([]byte(spec), CompileOptions{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\n got %v, want %q", spec, err, want)
		}
	}
	// The shortest data datagram carries the inner header too: 2 + 2 − 1
	// is 1, not negative.
	inner := `{"shaping":1,"framing":{"stages":[{"header":[{"name":"i","bytes":2,"kind":"const","value":7}]},{"header":[{"name":"l","bytes":2,"kind":"length","of":"rest","adjust":-1}]}]}}`
	if _, err := CompileJSON([]byte(inner), CompileOptions{}); err != nil {
		t.Fatalf("an inner header's bytes left out of the shortest datagram: %v", err)
	}
	// The outermost header's payload holds the inner header too, so a
	// payload length's least value is 2 − 2 = 0.
	payload := `{"shaping":1,"framing":{"stages":[{"header":[{"name":"i","bytes":2,"kind":"const","value":7}]},{"header":[{"name":"l","bytes":2,"kind":"length","of":"payload","varint":true,"adjust":-2}]}]}}`
	if _, err := CompileJSON([]byte(payload), CompileOptions{}); err != nil {
		t.Fatalf("an inner header left out of the shortest payload: %v", err)
	}
	// One below that is negative.
	if _, err := CompileJSON([]byte(strings.Replace(payload, `"adjust":-2`, `"adjust":-3`, 1)), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "shortest datagram") {
		t.Fatalf("a negative payload length: %v", err)
	}
	// With options of one length, replies are fine.
	ok := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"e"},"framing":{"stages":[{"header":[
	  {"name":"type","bytes":1,"kind":"message"},{"name":"t","bytes":8,"kind":"tag"},{"name":"c","kind":"choice","options":["0x01","0x02"]}],
	  "messages":{"data":{"value":1,"payload":true},"ping":{"value":2,"payload":false},"pong":{"value":3,"payload":false}},
	  "handshake":{"responder":[{"on":"ping","reply":"pong"}]}}]}}`
	if _, err := CompileJSON([]byte(ok), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
}

// The inject check reasons from the prefix: a STUN prelude, whose first
// byte is 0x00, contradicts the masked 0xc0, so the server provably refuses
// it as framed data.
func TestFramingTailInjectCheck(t *testing.T) {
	spec := strings.Replace(quicLikeFraming, `"framing"`, `"prelude":[{"when":"flow_start","content":{"stun_binding_request":{}}}],"framing"`, 1)
	if _, err := CompileJSON([]byte(spec), CompileOptions{}); err != nil {
		t.Fatal(err)
	}
}

// Padding on the tailed header, after the header (so after the tail) or
// after the payload, round-trips.
func TestFramingTailPadded(t *testing.T) {
	for _, after := range []string{"header", "payload"} {
		spec := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"pad"},"framing":{"stages":[
		  {"pad":{"wire_size":{"uniform":[600,1200]},"length_field":"pad_len","after":"` + after + `"},
		   "header":[{"name":"first","bytes":1,"kind":"const","value":64,"mask":192},
		             {"name":"pad_len","bytes":2,"kind":"length","of":"padding"},
		             {"name":"len","bytes":2,"kind":"length","of":"rest","varint":true},
		             {"name":"tag","bytes":8,"kind":"tag"},
		             {"name":"c","kind":"choice","options":["0x01","0x0202","0x030303"]}]}]}}`
		p := compileSpec(t, spec)
		pr := newPair(t, p)
		for round := 0; round < 10; round++ {
			for _, pkt := range testPackets() {
				pr.clk.advance(1e6)
				got, _ := pr.send(t, pkt)
				if len(got) != 1 || !bytes.Equal(got[0], pkt) {
					t.Fatalf("after %s: round trip of %d bytes: %d payloads", after, len(pkt), len(got))
				}
			}
		}
	}
}

// A salamander- or gecko-shaped header with a tail is no stock framing: a
// stock inbound reads a fixed 8-byte salt and would hand the tail to QUIC.
func TestFramingTailNotStock(t *testing.T) {
	plain := `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"header":[{"name":"salt","bytes":8,"kind":"random"}]},{"cipher":"blake2b256-xor","salt":"salt"}]}}`
	if p := compileSpec(t, plain); p.Class() != StockCompatible {
		t.Fatalf("plain salamander: %v", p.Class())
	}
	tailed := `{"shaping":1,"key":{"kdf":"raw"},"framing":{"stages":[{"header":[{"name":"salt","bytes":8,"kind":"random"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]}]},{"cipher":"blake2b256-xor","salt":"salt"}]}}`
	if p := compileSpec(t, tailed); p.Class() == StockCompatible {
		t.Fatalf("a tailed salamander header is %v", p.Class())
	} else if _, ok := p.Stock(); ok {
		t.Fatal("a tailed salamander header has a stock config")
	}
	g := mustParse(t, "gecko-compat")
	g.Expect = nil // its overhead and class are the stock spec's
	b, _ := json.Marshal(g)
	gt := strings.Replace(string(b), `{"name":"salt","bytes":8,"kind":"random"}`, `{"name":"salt","bytes":8,"kind":"random"},{"name":"c","kind":"choice","options":["0xaa","0xbbbb"]}`, 1)
	if gt == string(b) {
		t.Fatal("the gecko spec has no salt field to extend")
	}
	if p := compileSpec(t, gt); p.Class() == StockCompatible {
		t.Fatal("a tailed gecko header is stock")
	}
}

// An echo needs a value: a hex field or a random run past 8 bytes has none.
func TestFramingTailEchoNeedsValue(t *testing.T) {
	for _, f := range []string{`{"name":"h","kind":"hex","hex":"0x01020304"}`, `{"name":"h","bytes":16,"kind":"random"}`} {
		spec := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"e"},"framing":{"stages":[{"header":[` + f + `,{"name":"e","bytes":4,"kind":"echo","of":"h"},{"name":"t","bytes":8,"kind":"tag"}]}]}}`
		if _, err := CompileJSON([]byte(spec), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "no value to echo") {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A tail beside the framing's other machinery: a fragment stage, an
// AES-CTR IV over a long random run, conn_id, echo, a counter and replies,
// round-tripping both ways and answering a handshake.
func TestFramingTailFullStack(t *testing.T) {
	spec := `{"shaping":1,"key":{"kdf":"hkdf-sha256","info":"full"},"framing":{"stages":[
	  {"fragment":{"select":{"byte":0,"mask":128,"equals":128},"count":{"uniform":[2,3]},"reassembly":{"ttl_ms":1000,"max_per_peer":4,"max_total":64},
	   "header":[{"name":"f","bytes":1,"kind":"const","value":128},{"name":"mid","bytes":2,"kind":"counter","advance":"per_message"},
	             {"name":"fi","bits":4,"kind":"fragment_index"},{"name":"fc","bits":4,"kind":"fragment_count"}]}},
	  {"header":[{"name":"type","bits":4,"kind":"message"},{"name":"ver","bits":4,"kind":"const","value":1},
	             {"name":"cid","bytes":2,"kind":"conn_id"},{"name":"seq","bytes":2,"kind":"counter","start":"random"},
	             {"name":"ack","bytes":2,"kind":"echo","of":"seq"},{"name":"iv","bytes":9,"kind":"random"},
	             {"name":"tag","bytes":4,"kind":"tag"},{"name":"c","kind":"choice","options":["0xaa","0xbb"]},{"name":"r","bytes":1,"kind":"random"}],
	   "messages":{"data":{"value":1,"payload":true},"syn":{"value":4,"payload":false,"conn_id":"recv"},"state":{"value":2,"payload":false}},
	   "conn_id":{"initiator_recv":"random","send":"recv+1","responder_send":"peer_conn_id"},
	   "handshake":{"initiator":[{"send":"syn","before":"first_data"}],"responder":[{"on":"syn","reply":"state"}],"adopt_on":"data"}},
	  {"cipher":"aes-256-ctr","iv":{"header_bytes":[[7,16]],"block_counter":4}}]}}`
	p := compileSpec(t, spec)
	if p.Level() != levelFramingTail {
		t.Fatalf("level %d", p.Level())
	}
	pr := newPair(t, p)
	for round := 0; round < 5; round++ {
		for _, pkt := range testPackets() {
			pr.clk.advance(1e6)
			got, _ := pr.send(t, pkt)
			if !bytes.Equal(got[len(got)-1], pkt) {
				t.Fatalf("round trip of %d bytes", len(pkt))
			}
			if back := pr.reverse(t, pkt); len(back) != 1 || !bytes.Equal(back[0], pkt) {
				t.Fatalf("reverse round trip of %d bytes", len(pkt))
			}
		}
	}
}
