package glamour

import (
	"bytes"
	"encoding/binary"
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
