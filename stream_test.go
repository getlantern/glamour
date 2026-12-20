package glamour

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

// bip324Spec is §18.4's example, with the spec's key.
const bip324Spec = `{"shaping":1,"name":"bip324-test","key":{"kdf":"raw"},"stream":{
  "flights": [
    {"by": "client", "fields": [
      {"name": "r_c", "bytes": 64, "kind": "random"},
      {"name": "tag", "bytes": 32, "kind": "tag", "prf": "hmac-sha256", "over": ["r_c", "epoch"]},
      {"name": "garbage", "kind": "random", "bytes": {"uniform": [0, 4063]}, "until": "terminator"}]},
    {"by": "server", "after": "tag", "fields": [
      {"name": "r_s", "bytes": 64, "kind": "random"},
      {"name": "garbage", "kind": "random", "bytes": {"uniform": [0, 4095]}, "until": "terminator"},
      {"kind": "terminator"}, {"kind": "record", "empty": true}]},
    {"by": "client", "after": "r_s", "fields": [
      {"kind": "terminator"}, {"kind": "record", "empty": true}]}
  ],
  "opening": [
    {"by": "client", "records": [115]},
    {"by": "server", "waits_for": "client", "records": [115, 13, 13, 13]},
    {"by": "client", "waits_for": "server", "records": [13, 13, 13]}
  ],
  "keys": {"kdf": "hkdf-sha256", "salt": ["r_c", "r_s"], "info": "glamour/bip324-like"},
  "records": {
    "length": {"bytes": 3, "le": true, "cipher": "chacha20"},
    "header": {"bytes": 1, "decoy_bit": 7},
    "aead": "chacha20-poly1305",
    "max_contents": 16384
  },
  "classify": {"accept_ms": 300, "deadline_ms": 50, "epoch_s": 600, "replay_per_epoch": 65536}
}}`

var streamKey = bytes.Repeat([]byte{0x42}, 32)

// streamProg compiles bip324Spec after edit changes it.
func streamProg(t *testing.T, edit func(*Spec)) *Program {
	t.Helper()
	p, err := streamCompile(edit)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func streamCompile(edit func(*Spec)) (*Program, error) {
	s, err := Parse([]byte(bip324Spec))
	if err != nil {
		return nil, err
	}
	if edit != nil {
		edit(s)
	}
	return Compile(s, CompileOptions{})
}

func fixedDist(n int64) *Dist { return &Dist{Fixed: &n} }

// streamWall is the wall clock both ends run on unless a test moves one.
const streamWall = int64(1_800_000_000) * 1e9

func streamEnv(seed byte, wall int64) Env {
	s := [32]byte{seed}
	return Env{Key: streamKey, Seed: &s, Clock: func() int64 { return 0 }, WallStart: wall}
}

// streamPair connects a client through WrapStream to a server-side
// streamConn over a pipe, recording each side's writes.
func streamPair(t *testing.T, cp, sp *Program, ce, se Env) (net.Conn, *streamConn, *recorder, *recorder) {
	t.Helper()
	a, b := net.Pipe()
	cw, sw := &recorder{Conn: a}, &recorder{Conn: b}
	c, err := cp.WrapStream(cw, ce)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sp.newStreamConn(sw, se, sideServer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s, cw, sw
}

// echo answers every read on s with the same bytes, until an error.
func echo(s net.Conn) chan error {
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := s.Read(buf)
			if n > 0 {
				if _, werr := s.Write(buf[:n]); werr != nil {
					done <- werr
					return
				}
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	return done
}

func TestStreamCompile(t *testing.T) {
	p := streamProg(t, nil)
	if p.Level() != levelStream || LevelMax != levelStream || p.Class() != Engine || !p.HasStream() || p.HasTLSRules() {
		t.Fatalf("level %d class %v", p.Level(), p.Class())
	}
	if Capability != "glamour_v1.10" {
		t.Fatalf("Capability = %q", Capability)
	}
	q, err := CompileJSON(p.CanonicalJSON(), CompileOptions{})
	if err != nil || q.Hash() != p.Hash() {
		t.Fatalf("canonical round trip: %v", err)
	}
	if !bytes.Contains(p.CanonicalJSON(), []byte(`"decoy_bit":7`)) {
		t.Errorf("canonical: %s", p.CanonicalJSON())
	}
	// Specs without a stream section keep their level, and their hashes,
	// as main computed them before the section existed.
	r, err := CompileJSON([]byte(`{"shaping":1}`), CompileOptions{})
	if err != nil || r.Level() != 1 || r.HasStream() {
		t.Fatalf("plain spec: %v level %d", err, r.Level())
	}
	for name, want := range map[string]string{
		"gecko-compat":        "2381b2ffa326a4147c531a1544740ad99ae6a01e9fbdba9ae31dd23fddb64080",
		"h3-tagged":           "4959a7536c17996ac5cb04b6657654414808dae412a10887b1db4a9c3f285ad7",
		"initial-decoy":       "c6869d5408fe8c9d918b3a4f4cc1800579b323fe49cd1e998d8a098e88a36f63",
		"initial-split":       "64a755fe34fb718a0399db8b23518b96da68232c7c2f207ab790944b20eadd07",
		"pre-initial-junk":    "eb706bc456e2458af92fd5bc64e2d37801475279032fb3d6ca25ac76a289ed59",
		"quicprelude-default": "a3a5f00e1a93aaa94e8fba9eae2086aaf46632e420417c36d94c9d47cef703f3",
		"salamander-compat":   "a20b3930a3c4240b04c08e1bb3156c1e9a87b8d8e14196e84b4f455313d337d5",
		"utp-bt":              "d6e323ccb58eb93c72bfe44402a85f0aa8c6664b7937633db26efce814748fec",
		"webrtc-dtls":         "81bffd414fc1ad6019b0d124cda35eaa7c3b2b8a56b2478af435860b1330f49b",
	} {
		b, err := Builtin(name)
		if err != nil || b.HashHex() != want {
			t.Errorf("%s: %v, hash changed", name, err)
		}
	}
}

func TestStreamCompileErrors(t *testing.T) {
	cf := func(s *Spec, flight, field int) *StreamFieldSpec { return &s.Stream.Flights[flight].Fields[field] }
	for want, edit := range map[string]func(*Spec){
		"declares no key": func(s *Spec) { s.Key = nil },
		"must cover the client's opening bytes and epoch":  func(s *Spec) { s.Stream.Flights[0].Fields[1].Over = []string{"r_c"} },
		"must cover the client's opening bytes and epoch ": func(s *Spec) { s.Stream.Flights[0].Fields[1].Over = []string{"epoch"} },
		`"garbage" ends at the server's terminator, which no earlier flight sends`: func(s *Spec) {
			// The server holds its terminator back until the client's
			// flight, which waits for the server's garbage: a deadlock.
			sv := s.Stream.Flights[1].Fields
			s.Stream.Flights[1].Fields = sv[:2]
			s.Stream.Flights[2].After = "garbage"
			s.Stream.Flights[2].Fields[0].Name = "t_c"
			s.Stream.Flights = append(s.Stream.Flights, FlightSpec{By: "server", After: "t_c", Fields: sv[2:]})
		},
		"tls.client_hello rules":                func(s *Spec) { s.Rules = []RuleSpec{{On: OnSpec{Unit: uTLS, Dir: "out"}, Do: []StepSpec{}}} },
		"can't also have prelude":               func(s *Spec) { s.Transport = &TransportSpec{} },
		"length.bytes: 4":                       func(s *Spec) { s.Stream.Records.Length.Bytes = 4 },
		"length.cipher":                         func(s *Spec) { s.Stream.Records.Length.Cipher = "aes" },
		"header.bytes: 2":                       func(s *Spec) { s.Stream.Records.Header.Bytes = 2 },
		"decoy_bit: needs a bit":                func(s *Spec) { b := 8; s.Stream.Records.Header.DecoyBit = &b },
		"aead":                                  func(s *Spec) { s.Stream.Records.AEAD = "aes-gcm" },
		"max_contents: 0, not 1–65535":          func(s *Spec) { s.Stream.Records.MaxContents = 0 },
		"max_contents: 65536, not 1–65535":      func(s *Spec) { s.Stream.Records.MaxContents = 65536 },
		"records: 115 content bytes, not 0–100": func(s *Spec) { s.Stream.Records.MaxContents = 100 },
		"stream.flights: 0 flights":             func(s *Spec) { s.Stream.Flights = nil },
		"9 flights, not 1–8": func(s *Spec) {
			for range 6 {
				s.Stream.Flights = append(s.Stream.Flights, s.Stream.Flights[2])
			}
		},
		"the first flight is the client's":   func(s *Spec) { s.Stream.Flights[0].After = "r_s" },
		"needs after":                        func(s *Spec) { s.Stream.Flights[2].After = "" },
		`"nope" is no field the server sent`: func(s *Spec) { s.Stream.Flights[2].After = "nope" },
		"isn't past the field an earlier client": func(s *Spec) {
			s.Stream.Flights = append(s.Stream.Flights, FlightSpec{By: "client", After: "r_s", Fields: []StreamFieldSpec{{Kind: "record", Empty: true}}})
		},
		"the server's first flight must wait for the client's tag": func(s *Spec) { s.Stream.Flights[1].After = "r_c" },
		"0 tags": func(s *Spec) { cf(s, 0, 1).Kind, cf(s, 0, 1).PRF, cf(s, 0, 1).Over = "random", "", nil },
		"a tag sits only in the client's first flight": func(s *Spec) {
			s.Stream.Flights[1].Fields = append([]StreamFieldSpec{s.Stream.Flights[1].Fields[0], *cf(s, 0, 1)}, s.Stream.Flights[1].Fields[1:]...)
		},
		`prf: "siphash"`:                      func(s *Spec) { cf(s, 0, 1).PRF = "siphash" },
		"bytes: 8, not 16–32":                 func(s *Spec) { cf(s, 0, 1).Bytes = fixedDist(8) },
		"bytes: 33, not 16–32":                func(s *Spec) { cf(s, 0, 1).Bytes = fixedDist(33) },
		"over: 0 inputs":                      func(s *Spec) { cf(s, 0, 1).Over = nil },
		`over: "garbage" is no field`:         func(s *Spec) { cf(s, 0, 1).Over = []string{"garbage"} },
		`over: "epoch" twice`:                 func(s *Spec) { cf(s, 0, 1).Over = []string{"epoch", "epoch"} },
		"may reach 4096 bytes, over 4095":     func(s *Spec) { cf(s, 0, 2).Bytes = &Dist{Uniform: &[2]int64{0, 4064}} },
		"bytes: [0, 4096], not within 0–4095": func(s *Spec) { cf(s, 1, 1).Bytes = &Dist{Uniform: &[2]int64{0, 4096}} },
		"bytes: needs a fixed width":          func(s *Spec) { cf(s, 0, 0).Bytes = &Dist{Uniform: &[2]int64{60, 64}} },
		`until: "end"`:                        func(s *Spec) { cf(s, 0, 2).Until = "end" },
		"so the terminator must follow it": func(s *Spec) {
			s.Stream.Flights[1].Fields = append(s.Stream.Flights[1].Fields[:2], append([]StreamFieldSpec{{Kind: "random", Bytes: fixedDist(4)}}, s.Stream.Flights[1].Fields[2:]...)...)
		},
		"a terminator or record needs the session keys": func(s *Spec) {
			s.Stream.Flights[0].Fields = append(s.Stream.Flights[0].Fields, StreamFieldSpec{Kind: "terminator"})
			s.Stream.Flights[2].Fields = s.Stream.Flights[2].Fields[1:]
		},
		"a flight's record is empty": func(s *Spec) { cf(s, 2, 1).Empty = false },
		"sends a record before its terminator": func(s *Spec) {
			cf(s, 0, 2).Until, cf(s, 0, 2).Bytes = "", fixedDist(10)
			s.Stream.Flights[2].Fields = []StreamFieldSpec{{Kind: "record", Empty: true}, {Kind: "terminator"}}
		},
		"sends only records after its terminator": func(s *Spec) {
			s.Stream.Flights[2].Fields = append(s.Stream.Flights[2].Fields, StreamFieldSpec{Kind: "random", Bytes: fixedDist(4)})
		},
		"first field must be its opening bytes": func(s *Spec) { cf(s, 1, 0).Bytes = fixedDist(15) },
		"server sends no terminator": func(s *Spec) {
			s.Stream.Flights[1].Fields = s.Stream.Flights[1].Fields[:1]
		},
		"epoch is reserved":                     func(s *Spec) { cf(s, 1, 0).Name = "epoch" },
		`already has a field "r_c"`:             func(s *Spec) { cf(s, 0, 2).Name = "r_c" },
		"takes none of bytes":                   func(s *Spec) { cf(s, 2, 0).Bytes = fixedDist(16) },
		`kind: "length"`:                        func(s *Spec) { cf(s, 2, 0).Kind = "length" },
		"stream.keys: missing":                  func(s *Spec) { s.Stream.Keys = nil },
		`stream.keys.kdf: "raw"`:                func(s *Spec) { s.Stream.Keys.KDF = "raw" },
		"so two fields":                         func(s *Spec) { s.Stream.Keys.Salt = []string{"r_c"} },
		"needs a random field from each side":   func(s *Spec) { s.Stream.Keys.Salt = []string{"r_c", "r_c"} },
		`"tag" is neither side's opening bytes`: func(s *Spec) { s.Stream.Keys.Salt = []string{"tag", "r_s"} },
		"info: 129 bytes":                       func(s *Spec) { s.Stream.Keys.Info = strings.Repeat("i", 129) },
		"9 entries, over 8": func(s *Spec) {
			for range 6 {
				s.Stream.Opening = append(s.Stream.Opening, s.Stream.Opening[2])
			}
		},
		`opening[0].by: "peer"`:                 func(s *Spec) { s.Stream.Opening[0].By = "peer" },
		"a side waits for its peer, not itself": func(s *Spec) { s.Stream.Opening[1].WaitsFor = "server" },
		"the server has no earlier entry":       func(s *Spec) { s.Stream.Opening[0].WaitsFor = "server" },
		"records: 0 records, not 1–8":           func(s *Spec) { s.Stream.Opening[0].Records = nil },
		"records: 9 records, not 1–8":           func(s *Spec) { s.Stream.Opening[0].Records = make([]int, 9) },
		"records: -1 content bytes":             func(s *Spec) { s.Stream.Opening[0].Records = []int{-1} },
		"stream.classify: missing":              func(s *Spec) { s.Stream.Classify = nil },
		"accept_ms: 0":                          func(s *Spec) { s.Stream.Classify.AcceptMS = 0 },
		"deadline_ms: 301":                      func(s *Spec) { s.Stream.Classify.DeadlineMS = 301 },
		"epoch_s: 59":                           func(s *Spec) { s.Stream.Classify.EpochS = 59 },
		"replay_per_epoch: 0":                   func(s *Spec) { s.Stream.Classify.ReplayPerEpoch = 0 },
	} {
		_, err := streamCompile(edit)
		if want = strings.TrimSpace(want); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	// The ends of each range compile.
	for name, edit := range map[string]func(*Spec){
		"max garbage":          func(s *Spec) { s.Stream.Flights[0].Fields[2].Bytes = fixedDist(4063) },
		"16-byte tag":          func(s *Spec) { s.Stream.Flights[0].Fields[1].Bytes = fixedDist(16) },
		"2-byte length":        func(s *Spec) { s.Stream.Records.Length.Bytes, s.Stream.Records.MaxContents = 2, 65535 },
		"big-endian":           func(s *Spec) { s.Stream.Records.Length.LE = false },
		"decoy bit 0":          func(s *Spec) { b := 0; s.Stream.Records.Header.DecoyBit = &b },
		"no opening":           func(s *Spec) { s.Stream.Opening = nil },
		"epoch_s 86400":        func(s *Spec) { s.Stream.Classify.EpochS = 86400 },
		"salt reversed":        func(s *Spec) { s.Stream.Keys.Salt = []string{"r_s", "r_c"} },
		"server garbage named": func(s *Spec) { s.Stream.Flights[2].After = "garbage" },
	} {
		if _, err := streamCompile(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// streamRef holds a session's keys, derived here from §18.3's rules
// rather than by the codec.
type streamRef struct {
	term, length, aead [2][]byte
}

func streamRefKeys(t *testing.T, info string, rc, rs []byte) streamRef {
	t.Helper()
	prk, err := hkdf.Extract(sha256.New, streamKey, append(bytes.Clone(rc), rs...))
	if err != nil {
		t.Fatal(err)
	}
	var r streamRef
	for side, name := range []string{"client", "server"} {
		r.term[side], _ = hkdf.Expand(sha256.New, prk, info+"/"+name+"/terminator", 16)
		r.length[side], _ = hkdf.Expand(sha256.New, prk, info+"/"+name+"/length", 32)
		r.aead[side], _ = hkdf.Expand(sha256.New, prk, info+"/"+name+"/aead", 32)
	}
	return r
}

// open decrypts the record at the start of b, the side's nth, and returns
// its header, contents and wire length.
func (r streamRef) open(t *testing.T, side int, n uint64, b, aad []byte) (byte, []byte, int) {
	t.Helper()
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[:], n)
	ks, _ := chacha20.NewUnauthenticatedCipher(r.length[side], nonce[:])
	var l [3]byte
	ks.XORKeyStream(l[:], b[:3])
	size := int(l[0]) | int(l[1])<<8 | int(l[2])<<16
	a, _ := chacha20poly1305.New(r.aead[side])
	if len(b) < 3+1+size+16 {
		t.Fatalf("record %d of side %d: length %d past the %d bytes there", n, side, size, len(b))
	}
	pt, err := a.Open(nil, nonce[:], b[3:3+1+size+16], aad)
	if err != nil {
		t.Fatalf("record %d of side %d: %v", n, side, err)
	}
	return pt[0], pt[1:], 3 + 1 + size + 16
}

// TestStreamGolden checks the wire image against §18.3's byte counts, and
// the tag, terminators and records against keys derived here.
func TestStreamGolden(t *testing.T) {
	p := streamProg(t, nil)
	c, s, cw, sw := streamPair(t, p, p, streamEnv(1, streamWall), streamEnv(2, streamWall))
	done := echo(s)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo: %q %v", got, err)
	}
	c.Close()
	<-done

	w := cw.writes
	if len(w) != 4 {
		t.Fatalf("client writes %d, want 4", len(w))
	}
	// 1: 64 opening bytes, then garbage of [t, 4095], its first 32 the tag.
	if g := len(w[0]) - 64; g < 32 || g > 4095 {
		t.Fatalf("client garbage %d", g)
	}
	rc := w[0][:64]
	tk, _ := hkdf.Key(sha256.New, streamKey, nil, "glamour/stream/glamour/bip324-like/tag/600", 32)
	m := hmac.New(sha256.New, tk)
	m.Write(rc)
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(streamWall/1e9/600))
	m.Write(e[:])
	if !bytes.Equal(w[0][64:96], m.Sum(nil)) {
		t.Fatal("tag isn't HMAC-SHA256 over r_c and the epoch")
	}
	sv := sw.writes
	if len(sv) < 2 {
		t.Fatalf("server writes %d", len(sv))
	}
	rs := sv[0][:64]
	ref := streamRefKeys(t, "glamour/bip324-like", rc, rs)
	// Server flight: 64, garbage of [0, 4095], terminator, version record.
	gs := len(sv[0]) - 64 - 16 - 20
	if gs < 0 || gs > 4095 || !bytes.Equal(sv[0][64+gs:64+gs+16], ref.term[sideServer]) {
		t.Fatalf("server flight %d bytes", len(sv[0]))
	}
	hdr, body, n := ref.open(t, sideServer, 0, sv[0][64+gs+16:], sv[0][64:64+gs])
	if hdr != 0 || len(body) != 0 || n != 20 {
		t.Fatalf("server version record: %x %x %d", hdr, body, n)
	}
	// 3: the client's terminator, its version record authenticating its
	// garbage, tag included, and its opening's first record, 115 bytes.
	if len(w[1]) != 16+20+(3+1+115+16) || !bytes.Equal(w[1][:16], ref.term[sideClient]) {
		t.Fatalf("client second flight: %d bytes", len(w[1]))
	}
	if hdr, body, _ := ref.open(t, sideClient, 0, w[1][16:], w[0][64:]); hdr != 0 || len(body) != 0 {
		t.Fatalf("client version record: %x %x", hdr, body)
	}
	if _, body, _ := ref.open(t, sideClient, 1, w[1][36:], nil); len(body) != 115 {
		t.Fatalf("client version message %d bytes", len(body))
	}
	// 5: the server's opening, 115, 13, 13, 13.
	if len(sv[1]) != 135+3*33 {
		t.Fatalf("server opening %d bytes", len(sv[1]))
	}
	off := 0
	for i, want := range []int{115, 13, 13, 13} {
		_, body, n := ref.open(t, sideServer, uint64(1+i), sv[1][off:], nil)
		if len(body) != want {
			t.Fatalf("server opening record %d: %d bytes", i, len(body))
		}
		off += n
	}
	// 6: the client's last three, 13 bytes each; the inner bytes follow
	// in a write of their own, once the handshake is done.
	if len(w[2]) != 3*33 || len(w[3]) != 3+1+5+16 {
		t.Fatalf("client third write %d bytes", len(w[2]))
	}
	off = 0
	for i := range 3 {
		_, body, n := ref.open(t, sideClient, uint64(2+i), w[2][off:], nil)
		if len(body) != 13 {
			t.Fatalf("client opening record %d: %d bytes", i, len(body))
		}
		off += n
	}
	if _, body, _ := ref.open(t, sideClient, 5, w[3], nil); string(body) != "hello" {
		t.Fatalf("inner bytes %q", body)
	}
}

// TestStreamRoundTrip carries data both ways across record boundaries,
// with garbage at each end of its range.
func TestStreamRoundTrip(t *testing.T) {
	for i, g := range [][2]int64{{0, 0}, {4063, 4095}, {17, 1}} {
		p := streamProg(t, func(s *Spec) {
			if i == 2 { // a big-endian 2-byte length
				s.Stream.Records.Length.Bytes, s.Stream.Records.Length.LE = 2, false
			}
			s.Stream.Records.MaxContents = 100
			s.Stream.Opening[0].Records = []int{100}
			s.Stream.Flights[0].Fields[2].Bytes = fixedDist(g[0])
			s.Stream.Flights[1].Fields[1].Bytes = fixedDist(g[1])
			s.Stream.Opening[1].Records = []int{100, 0, 13, 13}
		})
		c, s, cw, sw := streamPair(t, p, p, streamEnv(3, streamWall), streamEnv(4, streamWall))
		done := echo(s)
		r := rand.New(rand.NewPCG(1, 2))
		var sent []byte
		got := make(chan []byte)
		go func() {
			var all []byte
			buf := make([]byte, 7) // reads cut records
			for len(all) < 3000 {
				n, err := c.Read(buf[:1+r.IntN(7)])
				if err != nil {
					break
				}
				all = append(all, buf[:n]...)
			}
			got <- all
		}()
		for _, n := range []int{0, 1, 99, 100, 101, 250, 1000, 1449} {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(len(sent) + i)
			}
			if k, err := c.Write(b); err != nil || k != n {
				t.Fatalf("write %d: %d %v", n, k, err)
			}
			sent = append(sent, b...)
		}
		if all := <-got; !bytes.Equal(all, sent) {
			t.Fatalf("garbage %v: got %d bytes back, sent %d", g, len(all), len(sent))
		}
		if len(cw.writes[0]) != 64+32+int(g[0]) || len(sw.writes[0]) != 64+int(g[1])+16+p.stream.lenBytes+17 {
			t.Fatalf("garbage %v: flights %d and %d bytes", g, len(cw.writes[0]), len(sw.writes[0]))
		}
		c.Close()
		<-done
	}
}

// fakeServer reads whatever the client sends and answers with reply,
// as a node that doesn't know the key would.
func fakeServer(t *testing.T, reply []byte) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 64)
		if _, err := io.ReadFull(b, buf); err != nil {
			return
		}
		go io.Copy(io.Discard, b)
		b.Write(reply)
	}()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a
}

// TestStreamTerminatorLimit checks the client gives up once 4095 + 16
// bytes after the server's opening hold no terminator, and not before.
func TestStreamTerminatorLimit(t *testing.T) {
	p := streamProg(t, nil)
	for _, n := range []int{4095 + 16, 4095 + 15} {
		reply := make([]byte, 64+n)
		newPRNG([32]byte{5}).fill(reply)
		c, err := p.WrapStream(fakeServer(t, reply), streamEnv(7, streamWall))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = c.Write([]byte("x"))
		switch {
		case n == 4095+16 && (!errors.Is(err, ErrStreamHandshake) || !errors.Is(err, errStreamNoTerminator)):
			t.Fatalf("%d bytes: %v", n, err)
		case n < 4095+16 && (!errors.Is(err, ErrStreamHandshake) || !errors.Is(err, os.ErrDeadlineExceeded)):
			t.Fatalf("%d bytes: %v, want the deadline", n, err)
		}
		// The failure closed the connection, and sticks.
		if _, err2 := c.Write([]byte("x")); !errors.Is(err2, ErrStreamHandshake) {
			t.Fatalf("second write: %v", err2)
		}
	}
}

// streamWithGarbage returns p with side's garbage forced to n bytes,
// past what the compiler allows.
func streamWithGarbage(p *Program, side, n int) *Program {
	q := *p
	c := *p.stream
	c.fields[side] = append([]sfield(nil), c.fields[side]...)
	i := c.term[side] - 1
	c.fields[side][i].size = &dist{kind: distFixed, lo: int64(n), hi: int64(n)}
	q.stream = &c
	return &q
}

// TestStreamGarbageAtLimit runs real handshakes whose garbage sits at the
// limit and one byte past it, each way.
func TestStreamGarbageAtLimit(t *testing.T) {
	p := streamProg(t, nil)
	for _, tc := range []struct {
		side, n int
		ok      bool
	}{{sideServer, 4095, true}, {sideServer, 4096, false}, {sideClient, 4063, true}, {sideClient, 4064, false}} {
		cp, sp := p, p
		if tc.side == sideServer {
			sp = streamWithGarbage(p, sideServer, tc.n)
		} else {
			cp = streamWithGarbage(p, sideClient, tc.n)
		}
		c, s, _, _ := streamPair(t, cp, sp, streamEnv(8, streamWall), streamEnv(9, streamWall))
		done := echo(s)
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Write([]byte("ping"))
		if err == nil {
			_, err = io.ReadFull(c, make([]byte, 4))
		}
		if tc.ok != (err == nil) {
			t.Fatalf("%s garbage %d: %v", sideNames[tc.side], tc.n, err)
		}
		c.Close()
		serr := <-done
		if !tc.ok && tc.side == sideClient && !errors.Is(serr, errStreamNoTerminator) {
			t.Fatalf("server: %v", serr)
		}
		if !tc.ok && tc.side == sideServer && !errors.Is(err, errStreamNoTerminator) {
			t.Fatalf("client: %v", err)
		}
	}
}

// TestStreamWrongKeyOrEpoch checks a server takes a tag from the epoch
// either side of its own, and nothing else.
func TestStreamWrongKeyOrEpoch(t *testing.T) {
	p := streamProg(t, nil)
	epoch := int64(600) * 1e9
	for _, tc := range []struct {
		name string
		key  []byte
		skew int64
		ok   bool
	}{
		{"same", streamKey, 0, true},
		{"epoch after", streamKey, epoch, true},
		{"epoch before", streamKey, -epoch, true},
		{"two epochs after", streamKey, 2 * epoch, false},
		{"two epochs before", streamKey, -2 * epoch, false},
		{"wrong key", bytes.Repeat([]byte{7}, 32), 0, false},
	} {
		ce := streamEnv(10, streamWall-streamWall%epoch+epoch/2+tc.skew)
		ce.Key = tc.key
		c, s, _, _ := streamPair(t, p, p, ce, streamEnv(11, streamWall-streamWall%epoch+epoch/2))
		done := echo(s)
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Write([]byte("ping"))
		if err == nil {
			_, err = io.ReadFull(c, make([]byte, 4))
		}
		if tc.ok != (err == nil) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		c.Close()
		if serr := <-done; !tc.ok && !errors.Is(serr, errStreamTag) {
			t.Fatalf("%s: server %v", tc.name, serr)
		}
	}
}

// handshaken returns a client and server done with their handshake.
func handshaken(t *testing.T, p *Program) (net.Conn, *streamConn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	c, err := p.WrapStream(a, streamEnv(12, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.newStreamConn(b, streamEnv(13, streamWall), sideServer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	errc := make(chan error, 1)
	go func() {
		x := make([]byte, 1)
		_, err := io.ReadFull(s, x)
		if err == nil && x[0] != 'x' {
			err = errors.New("first bytes")
		}
		errc <- err
	}()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return c, s, b
}

func TestStreamDecoyAndTamper(t *testing.T) {
	p := streamProg(t, nil)
	c, s, raw := handshaken(t, p)
	// A decoy, then data: the reader drops the decoy.
	go func() {
		s.wmu.Lock()
		out, _ := s.out.seal(nil, 0x80, []byte("decoy"), s.c)
		out, _ = s.out.seal(out, 0x7f, []byte("data"), s.c) // other bits don't mark a decoy
		s.wmu.Unlock()
		raw.Write(out)
	}()
	b := make([]byte, 16)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "data" {
		t.Fatalf("read %q %v", b[:n], err)
	}
	// A flipped bit fails the record, and closes the connection.
	go func() {
		s.wmu.Lock()
		out, _ := s.out.seal(nil, 0, []byte("data"), s.c)
		s.wmu.Unlock()
		out[5] ^= 1
		raw.Write(out)
	}()
	if _, err := c.Read(b); !errors.Is(err, errStreamAuth) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := c.Read(b); !errors.Is(err, errStreamAuth) {
		t.Fatalf("sticky: %v", err)
	}
}

func TestStreamRecordLimits(t *testing.T) {
	p := streamProg(t, nil)
	c, s, raw := handshaken(t, p)
	// A record over max_contents is refused from its length alone.
	go func() {
		s.wmu.Lock()
		out, _ := s.out.seal(nil, 0, make([]byte, s.c.max+1), s.c)
		s.wmu.Unlock()
		raw.Write(out[:s.c.lenBytes])
	}()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 16)); !errors.Is(err, errStreamRecordSize) {
		t.Fatalf("oversize: %v", err)
	}

	// The 2^32nd record goes out; the next closes the connection.
	c, s, _ = handshaken(t, p)
	sc := c.(*streamConn)
	sc.out.n = streamMaxRecords - 1
	s.in.n = streamMaxRecords - 1
	go io.Copy(io.Discard, s)
	if _, err := c.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("over")); !errors.Is(err, errStreamRecords) {
		t.Fatalf("past 2^32 records: %v", err)
	}
	if _, err := c.Write([]byte("again")); !errors.Is(err, errStreamRecords) {
		t.Fatalf("sticky: %v", err)
	}
}

// TestStreamOpeningMismatch checks a peer whose opening isn't the spec's
// fails the handshake.
func TestStreamOpeningMismatch(t *testing.T) {
	p := streamProg(t, nil)
	q := *p
	c := *p.stream
	c.opening = append([]streamOpening(nil), c.opening...)
	c.opening[1].sizes = []int{115, 13, 13, 14}
	q.stream = &c
	cl, s, _, _ := streamPair(t, p, &q, streamEnv(14, streamWall), streamEnv(15, streamWall))
	done := echo(s)
	cl.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cl.Write([]byte("x")); !errors.Is(err, errStreamScripted) || !errors.Is(err, ErrStreamHandshake) {
		t.Fatalf("mismatched opening: %v", err)
	}
	cl.Close()
	<-done
}

// TestStreamResume checks a record cut by the caller's read deadline
// resumes.
func TestStreamResume(t *testing.T) {
	p := streamProg(t, nil)
	c, s, raw := handshaken(t, p)
	s.wmu.Lock()
	out, _ := s.out.seal(nil, 0, []byte("late"), s.c)
	s.wmu.Unlock()
	go raw.Write(out[:5])
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	b := make([]byte, 16)
	if _, err := c.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("cut record: %v", err)
	}
	go raw.Write(out[5:])
	c.SetReadDeadline(time.Time{})
	if n, err := c.Read(b); err != nil || string(b[:n]) != "late" {
		t.Fatalf("resumed: %q %v", b[:n], err)
	}
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); acc <- c }()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-acc
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func TestStreamHalfClose(t *testing.T) {
	p := streamProg(t, nil)
	a, b := tcpPair(t)
	c, err := p.WrapStream(a, streamEnv(17, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	hc, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("no CloseWrite over TCP")
	}
	if _, ok := mustWrap(t, p, net.Pipe).(interface{ CloseWrite() error }); ok {
		t.Fatal("CloseWrite over a pipe")
	}
	if err := hc.CloseWrite(); !errors.Is(err, errStreamEarlyCloseWrite) {
		t.Fatalf("before the handshake: %v", err)
	}
	s, err := p.newStreamConn(b, streamEnv(18, streamWall), sideServer)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte)
	go func() { all, err := io.ReadAll(s); got <- all; _ = err }()
	if _, err := c.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	if err := hc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("more")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after CloseWrite: %v", err)
	}
	if all := <-got; string(all) != "bye" {
		t.Fatalf("server read %q", all)
	}
	// The read side still works.
	go s.Write([]byte("back"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "back" {
		t.Fatalf("read after CloseWrite: %q %v", buf, err)
	}
}

func mustWrap(t *testing.T, p *Program, pipe func() (net.Conn, net.Conn)) net.Conn {
	t.Helper()
	a, b := pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	c, err := p.WrapStream(a, streamEnv(19, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestStreamNeedsKey checks a stream wraps only with a key.
func TestStreamNeedsKey(t *testing.T) {
	p := streamProg(t, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := p.WrapStream(a, Env{}); err == nil {
		t.Fatal("wrapped without a key")
	}
}

// TestStreamFixedTerminator checks a terminator at a fixed offset, with no
// garbage to scan, is checked where it falls.
func TestStreamFixedTerminator(t *testing.T) {
	p := streamProg(t, func(s *Spec) {
		g := &s.Stream.Flights[1].Fields[1]
		g.Until, g.Bytes = "", fixedDist(10)
	})
	reply := make([]byte, 64+10+16)
	newPRNG([32]byte{6}).fill(reply)
	c, err := p.WrapStream(fakeServer(t, reply), streamEnv(20, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("x")); !errors.Is(err, errStreamNoTerminator) {
		t.Fatalf("wrong terminator: %v", err)
	}
	cl, s, _, _ := streamPair(t, p, p, streamEnv(21, streamWall), streamEnv(22, streamWall))
	done := echo(s)
	cl.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cl.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(cl, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	cl.Close()
	<-done
}

// noOpening is bip324Spec with no scripted opening.
func noOpening(s *Spec) { s.Stream.Opening = nil }

// TestStreamHandshakeEnds checks the handshake isn't done until the
// peer's flights have all arrived, even with no opening to wait for.
func TestStreamHandshakeEnds(t *testing.T) {
	p := streamProg(t, noOpening)
	// The server sends its opening bytes, then stalls.
	c, err := p.WrapStream(fakeServer(t, make([]byte, 64)), streamEnv(23, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrStreamHandshake) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled before its terminator: %v", err)
	}
}

// within fails the test unless f returns want within 3 s.
func within(t *testing.T, name string, want error, f func() error) {
	t.Helper()
	errc := make(chan error, 1)
	go func() { errc <- f() }()
	select {
	case err := <-errc:
		if !errors.Is(err, want) || !errors.Is(err, ErrStreamHandshake) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: still blocked", name)
	}
}

// TestStreamHandshakeCallerDeadlines checks deadlines set on the
// connection bound the handshake, blocked reading or writing, whether a
// Read or a Write started it, and set before wrapping or after.
func TestStreamHandshakeCallerDeadlines(t *testing.T) {
	p := streamProg(t, nil)
	write := func(c net.Conn) func() error {
		return func() error { _, err := c.Write([]byte("x")); return err }
	}
	read := func(c net.Conn) func() error {
		return func() error { _, err := c.Read(make([]byte, 1)); return err }
	}
	for _, op := range []struct {
		name string
		f    func(net.Conn) func() error
	}{{"write", write}, {"read", read}} {
		// A silent server: the handshake blocks reading.
		c, _ := p.WrapStream(fakeServer(t, nil), streamEnv(26, streamWall))
		c.SetDeadline(time.Now().Add(100 * time.Millisecond))
		within(t, op.name+" blocked reading", os.ErrDeadlineExceeded, op.f(c))

		// A server that never reads or writes: the handshake blocks
		// writing. Only a write deadline is set, so only its forwarding can
		// end the handshake: the receive half has no deadline of its own.
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		c, _ = p.WrapStream(a, streamEnv(27, streamWall))
		c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		within(t, op.name+" blocked writing", os.ErrDeadlineExceeded, op.f(c))

		// A deadline set before wrapping holds.
		raw := fakeServer(t, nil)
		raw.SetDeadline(time.Now().Add(100 * time.Millisecond))
		c, _ = p.WrapStream(raw, streamEnv(28, streamWall))
		within(t, op.name+" deadline set before wrapping", os.ErrDeadlineExceeded, op.f(c))
	}
}

// failingWrites fails every write after the first n.
type failingWrites struct {
	net.Conn
	n int
}

var errWriteFailed = errors.New("write failed")

func (c *failingWrites) Write(b []byte) (int, error) {
	if c.n == 0 {
		return 0, errWriteFailed
	}
	c.n--
	return c.Conn.Write(b)
}

// TestStreamHandshakeHalves checks a failure in either half of the
// handshake ends the other at once, with no deadline set.
func TestStreamHandshakeHalves(t *testing.T) {
	p := streamProg(t, nil)
	// The send of the second flight fails while the receive waits for the
	// server's garbage.
	c, _ := p.WrapStream(&failingWrites{Conn: fakeServer(t, make([]byte, 64)), n: 1}, streamEnv(34, streamWall))
	within(t, "failed send", errWriteFailed, func() error { _, err := c.Write([]byte("x")); return err })

	// The receive gives up on the terminator while the send of the first
	// flight waits for a server that never reads.
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	reply := make([]byte, 64+4095+16)
	newPRNG([32]byte{35}).fill(reply)
	go b.Write(reply)
	c, _ = p.WrapStream(a, streamEnv(36, streamWall))
	within(t, "failed receive", errStreamNoTerminator, func() error { _, err := c.Write([]byte("x")); return err })
}

// TestStreamLargeOpening checks each side's large opening record, which
// neither waits for, goes out while it receives the other's.
func TestStreamLargeOpening(t *testing.T) {
	p := streamProg(t, func(s *Spec) {
		s.Stream.Records.MaxContents = 65535
		s.Stream.Opening = []OpeningSpec{{By: "client", Records: []int{65535}}, {By: "server", Records: []int{65535}}}
	})
	c, s, _, _ := streamPair(t, p, p, streamEnv(37, streamWall), streamEnv(38, streamWall))
	done := echo(s)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("echo: %q %v", b, err)
	}
	c.Close()
	<-done
}

// TestStreamConcurrentWrites checks Writes under way together, the first
// of them starting the handshake, each go out whole.
func TestStreamConcurrentWrites(t *testing.T) {
	p := streamProg(t, nil)
	c, s, _, _ := streamPair(t, p, p, streamEnv(39, streamWall), streamEnv(40, streamWall))
	const n, size = 8, 100 << 10
	got := make(chan []byte)
	go func() { all, _ := io.ReadAll(s); got <- all }()
	errc := make(chan error, n)
	for i := range n {
		go func() { _, err := c.Write(bytes.Repeat([]byte{byte(i)}, size)); errc <- err }()
	}
	for range n {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	all := <-got
	if len(all) != n*size {
		t.Fatalf("got %d bytes", len(all))
	}
	seen := map[byte]bool{}
	for off := 0; off < len(all); off += size {
		run := all[off : off+size]
		if seen[run[0]] || !bytes.Equal(run, bytes.Repeat(run[:1], size)) {
			t.Fatalf("writes interleaved at %d", off)
		}
		seen[run[0]] = true
	}
}

// shortWrites takes in at most n bytes of a write, then fails, counting
// the writes it was given.
type shortWrites struct {
	net.Conn
	n, calls int
}

func (c *shortWrites) Write(b []byte) (int, error) {
	c.calls++
	return min(len(b), c.n), errWriteFailed
}

// TestStreamPartialWriteCount checks a Write cut short counts the bytes of
// whole records that went out, and no others.
func TestStreamPartialWriteCount(t *testing.T) {
	p := streamProg(t, func(s *Spec) {
		s.Stream.Records.MaxContents = 100
		s.Stream.Opening[0].Records = []int{100}
		s.Stream.Opening[1].Records = []int{100, 13, 13, 13}
	})
	// 250 bytes are records of 100, 100 and 50: 120, 120 and 70 bytes.
	for w, want := range map[int]int{0: 0, 119: 0, 120: 100, 239: 100, 240: 200, 309: 200, 310: 250} {
		c, _, _ := handshaken(t, p)
		sc := c.(*streamConn)
		sw := &shortWrites{Conn: sc.Conn, n: w}
		sc.Conn = sw
		n, err := c.Write(make([]byte, 250))
		if n != want || !errors.Is(err, errWriteFailed) {
			t.Errorf("socket took %d: Write = %d, %v; want %d", w, n, err, want)
		}
		// The failure sticks, with nothing more written.
		if n, err := c.Write([]byte("x")); n != 0 || !errors.Is(err, errWriteFailed) || sw.calls != 1 {
			t.Errorf("after the failure: Write = %d, %v, after %d writes", n, err, sw.calls)
		}
	}
}

// refServer answers a client's opening as a server would, with records
// sealed here, so a test can send what the codec wouldn't.
func refServer(t *testing.T, p *Program, records func(ref streamRef, seal func(hdr byte, contents []byte) []byte) []byte) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	go func() {
		rc := make([]byte, 64)
		if _, err := io.ReadFull(b, rc); err != nil {
			return
		}
		go io.Copy(io.Discard, b)
		rs := make([]byte, 64)
		ref := streamRefKeys(t, p.stream.info, rc, rs)
		n := uint64(0)
		seal := func(hdr byte, contents []byte) []byte {
			var nonce [12]byte
			binary.LittleEndian.PutUint64(nonce[:], n)
			n++
			ks, _ := chacha20.NewUnauthenticatedCipher(ref.length[sideServer], nonce[:])
			l := []byte{byte(len(contents)), byte(len(contents) >> 8), byte(len(contents) >> 16)}
			ks.XORKeyStream(l, l)
			aead, _ := chacha20poly1305.New(ref.aead[sideServer])
			return aead.Seal(l, nonce[:], append([]byte{hdr}, contents...), nil)
		}
		out := append(append(rs, ref.term[sideServer]...), records(ref, seal)...)
		b.Write(out)
	}()
	return a
}

// TestStreamScriptedRecords checks the peer's flight record is empty and
// no decoy, and so is each record of its opening.
func TestStreamScriptedRecords(t *testing.T) {
	p := streamProg(t, func(s *Spec) { s.Stream.Flights[1].Fields[1].Bytes = fixedDist(0) })
	for name, tc := range map[string]struct {
		recs func(seal func(byte, []byte) []byte) []byte
		want error
	}{
		"version record not empty": {func(seal func(byte, []byte) []byte) []byte { return seal(0, []byte("v")) }, errStreamScripted},
		"version record a decoy":   {func(seal func(byte, []byte) []byte) []byte { return seal(0x80, nil) }, errStreamScripted},
		"opening record a decoy": {func(seal func(byte, []byte) []byte) []byte {
			return append(seal(0, nil), seal(0x80, make([]byte, 115))...)
		}, errStreamScripted},
		"as scripted, then silence": {func(seal func(byte, []byte) []byte) []byte {
			return append(seal(0, nil), seal(0, make([]byte, 115))...)
		}, os.ErrDeadlineExceeded},
	} {
		conn := refServer(t, p, func(_ streamRef, seal func(byte, []byte) []byte) []byte { return tc.recs(seal) })
		c, _ := p.WrapStream(conn, streamEnv(30, streamWall))
		c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Write([]byte("x")); !errors.Is(err, tc.want) || !errors.Is(err, ErrStreamHandshake) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// TestStreamWriteBatches checks a large Write goes out in bounded writes.
func TestStreamWriteBatches(t *testing.T) {
	p := streamProg(t, func(s *Spec) {
		noOpening(s)
		s.Stream.Records.MaxContents = 1
	})
	c, s, cw, _ := streamPair(t, p, p, streamEnv(31, streamWall), streamEnv(32, streamWall))
	got := make(chan []byte)
	go func() { all, _ := io.ReadAll(s); got <- all }()
	data := make([]byte, 20000)
	newPRNG([32]byte{33}).fill(data)
	if n, err := c.Write(data); err != nil || n != len(data) {
		t.Fatalf("write: %d %v", n, err)
	}
	c.Close()
	if all := <-got; !bytes.Equal(all, data) {
		t.Fatalf("got %d bytes back", len(all))
	}
	for i, w := range cw.writes {
		if len(w) > streamWriteBatch+64 {
			t.Fatalf("write %d is %d bytes", i, len(w))
		}
	}
	if len(cw.writes) < 20000*21/streamWriteBatch {
		t.Fatalf("%d writes", len(cw.writes))
	}
}

// CloseWrite during a handshake that waits on a silent peer returns at once,
// so a caller can fall back to Close, rather than waiting behind it.
func TestStreamCloseWriteDuringHandshake(t *testing.T) {
	p := streamProg(t, nil)
	a, b := tcpPair(t)
	c, err := p.WrapStream(a, streamEnv(39, streamWall))
	if err != nil {
		t.Fatal(err)
	}
	go c.Read(make([]byte, 1)) // starts the handshake; the peer never answers
	// The handshake holds the write lock before its sender writes, so the
	// first byte reaching the peer means it's held.
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(b, make([]byte, 1)); err != nil {
		t.Fatalf("the handshake never started: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- c.(interface{ CloseWrite() error }).CloseWrite() }()
	select {
	case err := <-done:
		if !errors.Is(err, errStreamEarlyCloseWrite) {
			t.Fatalf("CloseWrite: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseWrite waited behind the handshake")
	}
	c.Close()
}

// gatedWrites holds every write until gate is closed, and closes entered
// when the first one arrives.
type gatedWrites struct {
	net.Conn
	gate    chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (c *gatedWrites) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	<-c.gate
	return c.Conn.Write(b)
}

// A failed handshake returns only once its send half has stopped, so no
// handshake write outlives the error the caller sees.
func TestStreamHandshakeWaitsForItsSender(t *testing.T) {
	p := streamProg(t, nil)
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	reply := make([]byte, 64+4095+16) // no terminator: the receive half fails
	newPRNG([32]byte{40}).fill(reply)
	replied := make(chan struct{})
	go func() { b.Write(reply); close(replied) }()
	go io.Copy(io.Discard, b)
	gate, entered := make(chan struct{}), make(chan struct{})
	c, _ := p.WrapStream(&gatedWrites{Conn: a, gate: gate, entered: entered}, streamEnv(41, streamWall))
	done := make(chan error, 1)
	go func() { _, err := c.Write([]byte("x")); done <- err }()
	// The sender is held in its write, and the receive half has read the
	// whole reply, so it is failing; only the join can still hold the
	// handshake back.
	for _, ch := range []chan struct{}{entered, replied} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("the handshake didn't get that far")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("returned with its send half still writing: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(gate)
	select {
	case err := <-done:
		if !errors.Is(err, errStreamNoTerminator) {
			t.Fatalf("handshake: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("never returned")
	}
}

// A handshake past its deadline fails with an error callers recognize as a
// timeout, as they would any deadline on the connection, and that still
// wraps ErrStreamHandshake and the deadline.
func TestStreamHandshakeTimeoutError(t *testing.T) {
	p := streamProg(t, nil)
	c, _ := p.WrapStream(fakeServer(t, nil), streamEnv(42, streamWall))
	c.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	if !errors.Is(err, ErrStreamHandshake) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("handshake: %v", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || !os.IsTimeout(err) {
		t.Errorf("not a timeout to callers: %T %v", err, err)
	}
	// A failure that isn't a timeout says so.
	c, _ = p.WrapStream(&failingWrites{Conn: fakeServer(t, make([]byte, 64))}, streamEnv(43, streamWall))
	_, err = c.Write([]byte("x"))
	if errors.As(err, &ne) && ne.Timeout() {
		t.Errorf("a write failure reported as a timeout: %v", err)
	}
}

func TestStreamTagKeyIsItsOwn(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	for _, label := range []string{"glamour/tag", "glamour/decoy-tag", "glamour/iv-pad"} {
		other, err := hkdf.Key(sha256.New, master, nil, label, 16)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range []string{"glamour", "glamour/decoy", "x"} {
			if label == streamTagLabel(info, 600) {
				t.Fatalf("info %q gives the label %q", info, label)
			}
			k, err := streamTagKey(master, info, 600)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(k[:16], other) {
				t.Fatalf("info %q: the stream tag key starts with the %q key", info, label)
			}
		}
	}
}

// TestStreamKeyID checks the key identity: equal across the raw and
// sha256-prefix aliases of one master key and across epoch_s, different
// under another key or stream info, unlike every key derived from the
// master, and unavailable with no stream section or no key.
func TestStreamKeyID(t *testing.T) {
	id := func(t *testing.T, edit func(*Spec), key []byte) []byte {
		t.Helper()
		b, err := streamProg(t, edit).StreamKeyID(Env{Key: key})
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != 32 {
			t.Fatalf("%d bytes", len(b))
		}
		return b
	}
	k := []byte("the operator's secret")
	h := sha256.Sum256(k)
	raw := id(t, nil, h[:])
	prefix := id(t, func(s *Spec) { s.Key = &KeySpec{KDF: "sha256-prefix"} }, k)
	if !bytes.Equal(raw, prefix) {
		t.Fatal("raw SHA-256(K) and sha256-prefix K differ")
	}
	if !bytes.Equal(raw, id(t, func(s *Spec) { s.Stream.Classify.EpochS = 300 }, h[:])) {
		t.Fatal("epoch_s changed the ID")
	}
	for name, other := range map[string][]byte{
		"another key":        id(t, nil, k),
		"sha256-prefix info": id(t, func(s *Spec) { s.Key = &KeySpec{KDF: "sha256-prefix", Info: "x"} }, k),
		"hkdf":               id(t, func(s *Spec) { s.Key = &KeySpec{KDF: "hkdf-sha256"} }, h[:]),
		"stream info":        id(t, func(s *Spec) { s.Stream.Keys.Info = "glamour/other" }, h[:]),
	} {
		if bytes.Equal(raw, other) {
			t.Fatalf("%s: the same ID", name)
		}
	}

	p := streamProg(t, nil)
	ks, err := p.deriveKeys(h[:])
	if err != nil {
		t.Fatal(err)
	}
	derived := [][]byte{ks.master, ks.chachaKey, ks.ivPad[:]}
	for _, label := range []string{"glamour/tag", "glamour/decoy-tag", "glamour/iv-pad"} {
		b, _ := hkdf.Key(sha256.New, ks.master, nil, label, 32)
		derived = append(derived, b)
	}
	for _, e := range []int64{p.stream.epochS, 1, 300, 3600} {
		b, _ := streamTagKey(ks.master, p.stream.info, e)
		derived = append(derived, b)
	}
	for i, d := range derived {
		if n := min(len(d), len(raw)); n > 0 && bytes.Equal(raw[:n], d[:n]) {
			t.Fatalf("the ID matches derived key %d", i)
		}
	}

	if _, err := p.StreamKeyID(Env{}); err == nil {
		t.Fatal("no key: no error")
	}
	np, err := Builtin(BuiltinNames()[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := np.StreamKeyID(Env{Key: h[:]}); err == nil || np.HasStream() {
		t.Fatalf("no stream section: %v", err)
	}
}
