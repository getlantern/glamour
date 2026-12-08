package interop

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/sagernet/quic-go"
)

// selfSigned returns an ECDSA P-256 certificate: Chrome's
// signature_algorithms, which ChromeParrot sends, has no Ed25519.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"server.example"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// recorder keeps a copy of every datagram written through it.
type recorder struct {
	net.Conn
	mu  sync.Mutex
	out [][]byte
}

func (r *recorder) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.out = append(r.out, append([]byte(nil), b...))
	r.mu.Unlock()
	return r.Conn.Write(b)
}

func (r *recorder) sent() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.out...)
}

// connPacketConn presents a connected glamour.Conn to quic-go as the
// net.PacketConn it dials over, recording what quic-go itself wrote.
type connPacketConn struct {
	*glamour.Conn
	peer net.Addr
	rec  recorder
}

func (c *connPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.peer, err
}

// WriteTo holds the recorder's lock across the wire write, so reading under
// that lock sees both recorders at the same point.
func (c *connPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.rec.mu.Lock()
	defer c.rec.mu.Unlock()
	c.rec.out = append(c.rec.out, append([]byte(nil), b...))
	return c.Write(b)
}

// cryptoFrames decrypts a client Initial independently of glamour's own
// code and returns the data of each CRYPTO frame, so the test checks what a
// censor decrypting the packet would see.
func cryptoFrames(t *testing.T, v quic.Version, d []byte) [][]byte {
	t.Helper()
	salt, _ := hexBytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	prefix := "quic "
	if v == quic.Version2 {
		salt, _ = hexBytes("0dede3def700a6db819381be6e269dcbf9bd2ed9")
		prefix = "quicv2 "
	}
	label := func(secret []byte, l string, n int) []byte {
		full := "tls13 " + l
		info := binary.BigEndian.AppendUint16(nil, uint16(n))
		info = append(append(append(info, byte(len(full))), full...), 0)
		out, err := hkdf.Expand(sha256.New, secret, string(info), n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	dcid := d[6 : 6+int(d[5])]
	o := 6 + len(dcid)
	o += 1 + int(d[o])
	tl, n := varint(d[o:])
	o += n + int(tl)
	length, n := varint(d[o:])
	o += n
	pnOff, end := o, o+int(length)
	prk, _ := hkdf.Extract(sha256.New, dcid, salt)
	client := label(prk, "client in", 32)
	kb, _ := aes.NewCipher(label(client, prefix+"key", 16))
	aead, _ := cipher.NewGCM(kb)
	iv := label(client, prefix+"iv", 12)
	hb, _ := aes.NewCipher(label(client, prefix+"hp", 16))
	p := append([]byte(nil), d[:end]...)
	mask := make([]byte, 16)
	hb.Encrypt(mask, p[pnOff+4:pnOff+20])
	p[0] ^= mask[0] & 0x0f
	pnLen := int(p[0]&3) + 1
	nonce := append([]byte(nil), iv...)
	for i := 0; i < pnLen; i++ {
		p[pnOff+i] ^= mask[1+i]
		nonce[12-pnLen+i] ^= p[pnOff+i]
	}
	pt, err := aead.Open(nil, nonce, p[pnOff+pnLen:], p[:pnOff+pnLen])
	if err != nil {
		t.Fatalf("Initial does not decrypt: %v", err)
	}
	var out [][]byte
	for i := 0; i < len(pt); {
		switch pt[i] {
		case 0x00, 0x01:
			i++
		case 0x06:
			i++
			_, n := varint(pt[i:])
			i += n
			l, n := varint(pt[i:])
			i += n
			out = append(out, pt[i:i+int(l)])
			i += int(l)
		default:
			t.Fatalf("unexpected frame %#x in a first Initial", pt[i])
		}
	}
	return out
}

func varint(b []byte) (uint64, int) {
	n := 1 << (b[0] >> 6)
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

func hexBytes(s string) ([]byte, error) {
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			default:
				v |= byte(c-'a') + 10
			}
		}
		b[i] = v
	}
	return b, nil
}

// TestInitialRewriteAgainstStockQUIC dials a stock quic-go server (the
// sagernet fork sing-quic's hysteria2 inbound runs) through the
// initial-split spec, for QUIC v1 and v2, and checks the handshake and an
// echo survive Initials whose ClientHello is cut, shuffled and interleaved
// with PINGs. This is the claim class client_only makes: no server change.
//
// The fork already cuts the ClientHello inside the SNI by default, and
// applies Chrome's chaos protection when parroting Chrome (DESIGN.md §8.1).
// "stack cuts off" isolates glamour's effect; the other two check that
// glamour's rewrite composes with what the stack does.
func TestInitialRewriteAgainstStockQUIC(t *testing.T) {
	prog := program(t, "initial-split")
	if prog.Class() != glamour.ClientOnly {
		t.Fatalf("class %v", prog.Class())
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	t.Run("stack cuts off", func(t *testing.T) {
		t.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
		dialThroughInitialSplit(t, prog, ln.Addr(), stackCutsOff)
	})
	t.Run("stack default", func(t *testing.T) { dialThroughInitialSplit(t, prog, ln.Addr(), stackDefault) })
	t.Run("chrome parrot", func(t *testing.T) { dialThroughInitialSplit(t, prog, ln.Addr(), chromeParrot) })
}

type stackMode int

const (
	stackCutsOff stackMode = iota
	stackDefault
	chromeParrot
)

func dialThroughInitialSplit(t *testing.T, prog *glamour.Program, srv net.Addr, mode stackMode) {
	hints := prog.QUICHints(false)
	sni := []byte("blocked.example.com")
	whole := func(frames [][]byte) bool {
		for _, f := range frames {
			if bytes.Contains(f, sni) {
				return true
			}
		}
		return false
	}
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		rewritten := 0
		for seed := byte(0); seed < 12; seed++ {
			inner, outer := dialSeed(t, prog, srv, v, seed, sni, hints.InitialPacketSize, mode == chromeParrot)
			switch mode {
			case stackCutsOff:
				if !whole(cryptoFrames(t, v, inner)) {
					t.Fatalf("%v seed %d: with its own cutting off, quic-go's first Initial should carry the SNI in one frame", v, seed)
				}
				if whole(cryptoFrames(t, v, outer)) {
					t.Fatalf("%v seed %d: a CRYPTO frame on the wire still carries the whole SNI", v, seed)
				}
			case stackDefault:
				// Proves the environment variable didn't leak from the
				// subtest before: quic-go cut the SNI itself.
				if whole(cryptoFrames(t, v, inner)) {
					t.Fatalf("%v seed %d: quic-go's default first Initial carries the whole SNI", v, seed)
				}
			}
			if !bytes.Equal(inner, outer) {
				rewritten++
				// initial-split cuts the ClientHello into 2–4 pieces.
				if mode != chromeParrot {
					if n, m := len(cryptoFrames(t, v, outer)), len(cryptoFrames(t, v, inner)); n < 2 || n < m {
						t.Fatalf("%v seed %d: %d CRYPTO frames on the wire, %d from quic-go", v, seed, n, m)
					}
				}
				if g := len(outer) - len(inner); g < 0 || g > 17 {
					t.Fatalf("first Initial grew by %d bytes", g)
				}
				if len(outer) > max(1232, len(inner)) {
					t.Fatalf("first Initial is %d bytes (quic-go wrote %d), over the IPv6 minimum", len(outer), len(inner))
				}
			}
		}
		t.Logf("%v: %d of 12 first Initials rewritten", v, rewritten)
		if rewritten == 0 {
			t.Fatalf("%v: no first Initial was rewritten", v)
		}
	}
}

// dialSeed runs one handshake and echo through prog, and returns the first
// datagram quic-go wrote and the first one that went on the wire.
func dialSeed(t *testing.T, prog *glamour.Program, srv net.Addr, v quic.Version, seed byte, sni []byte, size uint16, parrot bool) (inner, outer []byte) {
	t.Helper()
	raw, err := net.DialUDP("udp4", nil, srv.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wire := &recorder{Conn: raw}
	s := [32]byte{seed}
	gc, err := prog.WrapConn(wire, glamour.Env{Role: glamour.RoleClient, Seed: &s})
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	pc := &connPacketConn{Conn: gc, peer: srv}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: string(sni), NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{v}, InitialPacketSize: size, DisablePathMTUDiscovery: true, ChromeParrot: parrot})
	if err != nil {
		t.Fatalf("%v seed %d: handshake: %v", v, seed, err)
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	st.SetDeadline(deadline)
	msg := bytes.Repeat([]byte("glamour "), 4500)
	go st.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("%v seed %d: echo: %v", v, seed, err)
	}
	pc.rec.mu.Lock()
	in, out := pc.rec.out, wire.sent()
	pc.rec.mu.Unlock()
	if len(in) == 0 || len(out) != len(in) {
		t.Fatalf("%d datagrams from quic-go, %d on the wire", len(in), len(out))
	}
	return in[0], out[0]
}

// echoServer runs a quic-go echo server on pc.
func echoServer(t *testing.T, pc net.PacketConn) *quic.Listener {
	t.Helper()
	ln, err := quic.Listen(pc, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	return ln
}

// dialEcho dials srv through prog and runs a 35 KB echo.
func dialEcho(t *testing.T, prog *glamour.Program, srv net.Addr, v quic.Version, seed byte, timeout time.Duration) error {
	raw, err := net.DialUDP("udp4", nil, srv.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	s := [32]byte{seed}
	gc, err := prog.WrapConn(raw, glamour.Env{Role: glamour.RoleClient, Seed: &s})
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	pc := &connPacketConn{Conn: gc, peer: srv}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: "blocked.example.com", NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{v}, InitialPacketSize: prog.QUICHints(false).InitialPacketSize, DisablePathMTUDiscovery: true})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return err
	}
	msg := bytes.Repeat([]byte("glamour "), 4500)
	go st.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo corrupted")
	}
	return nil
}

// TestInitialDecoyNeedsNormalizer is the engine-class claim, both halves:
//   - A stock quic-go server (what sing-quic's hysteria2 inbound runs) closes
//     the connection on CircumVolve's fake-ACK and decoy-CRYPTO Initials,
//     which is why these specs are engine class.
//   - The same server behind glamour's inbound, which normalizes Initials
//     before quic-go reads them, completes every handshake.
func TestInitialDecoyNeedsNormalizer(t *testing.T) {
	prog := program(t, "initial-decoy")
	if prog.Class() != glamour.Engine {
		t.Fatalf("class %v", prog.Class())
	}
	reserved, err := glamour.CompileJSON([]byte(`{"shaping": 1, "initial": {"header": {"reserved_bits": 3}}}`), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := glamour.CompileJSON([]byte(`{"shaping": 1, "initial": {"decoy": [{"offset": 9000, "size": 4}]}}`), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	specs := map[string]*glamour.Program{"initial-decoy": prog, "reserved bits": reserved, "decoy only": decoy}
	t.Run("stock server rejects", func(t *testing.T) {
		stock := echoServer(t, udp(t))
		for name, p := range specs {
			for seed := byte(0); seed < 4; seed++ {
				err := dialEcho(t, p, stock.Addr(), quic.Version1, seed, 2*time.Second)
				if seed == 0 {
					t.Logf("%s: %v", name, err)
				}
				if err == nil {
					t.Fatalf("%s seed %d: a stock server accepted it; the spec wouldn't need to be engine class", name, seed)
				}
			}
		}
	})
	t.Run("glamour inbound accepts", func(t *testing.T) {
		for name, p := range specs {
			gpc, err := p.WrapPacketConn(udp(t), glamour.Env{Role: glamour.RoleServer}, glamour.ServerLimits{})
			if err != nil {
				t.Fatal(err)
			}
			srv := echoServer(t, gpc)
			for _, v := range []quic.Version{quic.Version1, quic.Version2} {
				for seed := byte(0); seed < 12; seed++ {
					if err := dialEcho(t, p, srv.Addr(), v, seed, 10*time.Second); err != nil {
						t.Fatalf("%s %v seed %d: %v", name, v, seed, err)
					}
				}
			}
			if n := gpc.Stats().InitialsNormalized.Load(); n < 24 {
				t.Fatalf("%s: %d Initials normalized for 24 connections", name, n)
			} else {
				t.Logf("%s: %d Initials normalized for 24 connections", name, n)
			}
		}
	})
}

// TestInitialLayoutAgainstStockQUIC: placed PADDING and widened CRYPTO
// varints are client_only, so a stock quic-go server completes the
// handshake and echo, over QUIC v1 and v2, with quic-go's ClientHello
// scrambling on (its default, many CRYPTO frames and no PADDING) and off.
func TestInitialLayoutAgainstStockQUIC(t *testing.T) {
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	specs := map[string]string{
		"layout": `{"shaping": 1, "initial": {
			"crypto": {"pieces": 2, "offset_width": {"uniform": [1, 4]}, "length_width": {"uniform": [2, 4]}},
			"padding": {"lead": {"uniform": [8, 200]}, "between": {"uniform": [0, 40]}}}}`,
		"widths": `{"shaping": 1, "initial": {"crypto": {"offset_width": 8, "length_width": 8}}}`,
	}
	for _, scramble := range []bool{true, false} {
		if !scramble {
			t.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
		}
		for name, js := range specs {
			prog, err := glamour.CompileJSON([]byte(js), glamour.CompileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if prog.Class() != glamour.ClientOnly {
				t.Fatalf("%s: class %v", name, prog.Class())
			}
			size := prog.QUICHints(false).InitialPacketSize
			for _, v := range []quic.Version{quic.Version1, quic.Version2} {
				rewritten := 0
				for seed := byte(0); seed < 12; seed++ {
					inner, outer := dialSeed(t, prog, ln.Addr(), v, seed, []byte("blocked.example.com"), size, false)
					if !bytes.Equal(inner, outer) {
						rewritten++
						if len(outer) > max(1232, len(inner)) {
							t.Fatalf("first Initial is %d bytes (quic-go wrote %d)", len(outer), len(inner))
						}
					}
				}
				// Trimmed PADDING and widths never stop a rewrite, even of a
				// first Initial an ML-KEM key share filled with CRYPTO data.
				if rewritten != 12 {
					t.Fatalf("%s, scrambling %v, %v: %d of 12 first Initials rewritten", name, scramble, v, rewritten)
				}
			}
		}
	}
}

// lowKey and decoyKey are the key a low decoy's tag is made and checked
// with, on both ends.
const lowKey = `"key":{"kdf":"hkdf-sha256","info":"low"},`

var decoyKey = []byte("0123456789abcdef0123456789abcdef")

// TestLowDecoysAcrossHelloRetryRequest runs low decoys through a
// HelloRetryRequest (§17.5). The client's second ClientHello continues the
// same CRYPTO stream from the first one's end, where a low decoy sits, so
// the decoys must be stripped from the first Initial or the server reads
// one as the second ClientHello's start. It shows they are, and that the
// handshakes complete. It can't show the normalizer keeps a second
// ClientHello packed beside the first one's header: here quic-go sends no
// such packet, and those it sends after the retry carry a new connection
// ID, whose keys don't open them, so both sides leave them alone.
// TestNormalizeLeavesSecondClientHello covers that packet. A server that prefers only P-256, which quic-go's client
// doesn't key-share first, makes every handshake retry. Behind glamour's
// inbound, every handshake completes, with a low decoy or with no rewrite
// at all. Without the retry a stock server closes on each low decoy,
// which is why they are engine class. (With it, a stock server can survive
// a decoy that the second ClientHello happens to overwrite, so the retry
// proves nothing about a stock server.)
func TestLowDecoysAcrossHelloRetryRequest(t *testing.T) {
	compile := func(js string) *glamour.Program {
		t.Helper()
		p, err := glamour.CompileJSON([]byte(js), glamour.CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	clients := map[string]*glamour.Program{
		// Just past the ClientHello, as the dual-ClientHello program places
		// its decoy. (Its decoy ClientHello, some 100 bytes, needs more room
		// than quic-go's first Initial has, so the unit tests cover it.)
		"initial, just past the ClientHello": compile(`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":0,"size":{"uniform":[8,16]}}]}}`),
		"initial, at 4096 (Pakistan)":        compile(`{"shaping":1,` + lowKey + `"initial":{"decoy":[{"offset":4096,"size":{"uniform":[8,16]}}],"padding":{"lead":{"uniform":[0,20]}}}}`),
		"rule, below 8192": compile(`{"shaping":1,` + lowKey + `"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[
			{"insert":{"frame":"crypto","offset":{"uniform":[0,4096]},"size":{"uniform":[8,16]}}},{"split":{"field":"crypto","pieces":2}}]}]}`),
	}
	for name, p := range clients {
		if p.Level() != 5 || p.Class() != glamour.Engine {
			t.Fatalf("%s: level %d, %v", name, p.Level(), p.Class())
		}
	}
	hrr := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"glamour"},
		CurvePreferences: []tls.CurveID{tls.CurveP256}}
	t.Run("stock server rejects", func(t *testing.T) {
		stock := echoServer(t, udp(t))
		for name, p := range clients {
			for _, v := range []quic.Version{quic.Version1, quic.Version2} {
				for seed := byte(0); seed < 4; seed++ {
					if _, err := dialEchoHRR(t, p, stock.Addr(), v, seed); err == nil {
						t.Fatalf("%s %v seed %d: a stock server accepted a low decoy", name, v, seed)
					}
				}
			}
		}
	})
	t.Run("glamour inbound accepts", func(t *testing.T) {
		// The server runs a low-decoy spec, so its normalizer is on for
		// every client, including one whose Initials glamour doesn't touch.
		clients["no rewrite"] = compile(`{"shaping":1}`)
		gpc, err := clients["rule, below 8192"].WrapPacketConn(udp(t), glamour.Env{Role: glamour.RoleServer, Key: decoyKey}, glamour.ServerLimits{})
		if err != nil {
			t.Fatal(err)
		}
		srv := echoServerTLS(t, gpc, hrr)
		for name, p := range clients {
			before := gpc.Stats().InitialsNormalized.Load()
			for _, v := range []quic.Version{quic.Version1, quic.Version2} {
				for seed := byte(0); seed < 12; seed++ {
					did, err := dialEchoHRR(t, p, srv.Addr(), v, seed)
					if err != nil {
						t.Fatalf("%s %v seed %d: %v", name, v, seed, err)
					}
					if !did {
						t.Fatalf("%s %v seed %d: no HelloRetryRequest, so the test proves nothing", name, v, seed)
					}
				}
			}
			// Each low-decoy connection's first Initial had a decoy to strip.
			if n := gpc.Stats().InitialsNormalized.Load() - before; name != "no rewrite" && n < 24 {
				t.Fatalf("%s: %d Initials normalized for 24 connections", name, n)
			}
		}
	})
}

// echoServerTLS is echoServer with its own TLS configuration.
func echoServerTLS(t *testing.T, pc net.PacketConn, conf *tls.Config) *quic.Listener {
	t.Helper()
	ln, err := quic.Listen(pc, conf, &quic.Config{Versions: []quic.Version{quic.Version1, quic.Version2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				s, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
		}
	}()
	return ln
}

// dialEchoHRR is dialEcho that also reports whether the handshake took a
// HelloRetryRequest.
func dialEchoHRR(t *testing.T, prog *glamour.Program, srv net.Addr, v quic.Version, seed byte) (bool, error) {
	raw, err := net.DialUDP("udp4", nil, srv.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	s := [32]byte{seed}
	gc, err := prog.WrapConn(raw, glamour.Env{Role: glamour.RoleClient, Seed: &s, Key: decoyKey})
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	pc := &connPacketConn{Conn: gc, peer: srv}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: "blocked.example.com", NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{v}, InitialPacketSize: prog.QUICHints(false).InitialPacketSize, DisablePathMTUDiscovery: true})
	if err != nil {
		return false, err
	}
	defer conn.CloseWithError(0, "")
	did := conn.ConnectionState().TLS.HelloRetryRequest
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return did, err
	}
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return did, err
	}
	msg := bytes.Repeat([]byte("glamour "), 4500)
	go st.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		return did, err
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo corrupted")
	}
	return did, nil
}
