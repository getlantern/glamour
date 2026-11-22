package interop

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/getlantern/warren/transport/hy2"
	"github.com/getlantern/warren/utpshape"
	"github.com/sagernet/sing-quic/hysteria2"
)

var secret = []byte("shared obfs secret")

func udp(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func program(t testing.TB, name string) *glamour.Program {
	t.Helper()
	p, err := glamour.Builtin(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func shaped(t testing.TB, name string, pc net.PacketConn) net.PacketConn {
	t.Helper()
	c, err := program(t, name).WrapPacketConn(pc, glamour.Env{Key: secret, Role: glamour.RolePeer}, glamour.ServerLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func initial(n int) []byte {
	p := bytes.Repeat([]byte{0x42}, n)
	p[0] = 0xc3
	binary.BigEndian.PutUint32(p[1:], 1)
	return p
}

func short(n int, b byte) []byte {
	p := bytes.Repeat([]byte{b}, n)
	p[0] = 0x40 | b&0x3f
	return p
}

// exchange sends packets a→b and b→a and checks they arrive intact.
func exchange(t *testing.T, a, b net.PacketConn) {
	t.Helper()
	buf := make([]byte, 4096)
	pkts := [][]byte{initial(1200), short(40, 1), short(1200, 2), initial(1350), short(1, 3)}
	for dir, ends := range [][2]net.PacketConn{{a, b}, {b, a}} {
		from, to := ends[0], ends[1]
		for _, pkt := range pkts {
			// sing-quic's vectorised Salamander scrambles the caller's buffer
			// in place, so send a copy.
			if _, err := from.WriteTo(bytes.Clone(pkt), to.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			to.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := to.ReadFrom(buf)
			if err != nil {
				t.Fatalf("direction %d, %d-byte packet: %v", dir, len(pkt), err)
			}
			if !bytes.Equal(buf[:n], pkt) {
				t.Fatalf("direction %d: got %d bytes, want %d", dir, n, len(pkt))
			}
		}
	}
}

// TestUTPShapeInterop: the utp-bt spec speaks warren's utpshape in both
// roles (§4.5).
func TestUTPShapeInterop(t *testing.T) {
	t.Run("glamour opens", func(t *testing.T) {
		exchange(t, shaped(t, "utp-bt", udp(t)), utpshape.New(udp(t), secret))
	})
	t.Run("utpshape opens", func(t *testing.T) {
		exchange(t, utpshape.New(udp(t), secret), shaped(t, "utp-bt", udp(t)))
	})
}

// dropFirst loses the first datagram written, as a lossy path loses a SYN.
type dropFirst struct {
	net.PacketConn
	dropped bool
}

func (d *dropFirst) WriteTo(b []byte, a net.Addr) (int, error) {
	if !d.dropped {
		d.dropped = true
		return len(b), nil
	}
	return d.PacketConn.WriteTo(b, a)
}

// TestUTPSurvivesLostSyn: adopt_on data recovers a connection whose SYN was
// lost, in both directions, as utpshape does.
func TestUTPSurvivesLostSyn(t *testing.T) {
	exchange(t, utpshape.New(&dropFirst{PacketConn: udp(t)}, secret), shaped(t, "utp-bt", udp(t)))
	exchange(t, shaped(t, "utp-bt", &dropFirst{PacketConn: udp(t)}), utpshape.New(udp(t), secret))
}

// TestUTPHandshakeOnWire checks glamour opens with the same 20-byte ST_SYN
// utpshape does and is answered with ST_STATE.
func TestUTPHandshakeOnWire(t *testing.T) {
	raw := udp(t)
	peer := utpshape.New(udp(t), secret)
	go func() {
		buf := make([]byte, 2048)
		peer.ReadFrom(buf)
	}()
	g := shaped(t, "utp-bt", &tap{PacketConn: raw, t: t})
	g.WriteTo(short(100, 1), peer.LocalAddr())
	raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, _, err := raw.ReadFrom(buf)
	if err != nil || n != 20 || buf[0] != 0x21 {
		t.Fatalf("expected a 20-byte ST_STATE (0x21), got %d bytes %x (%v)", n, buf[:n], err)
	}
}

type tap struct {
	net.PacketConn
	t     *testing.T
	count int
}

func (c *tap) WriteTo(b []byte, a net.Addr) (int, error) {
	if c.count == 0 && (len(b) != 20 || b[0] != 0x41) {
		c.t.Errorf("first datagram is %d bytes starting %#x, want a 20-byte ST_SYN (0x41)", len(b), b[0])
	}
	c.count++
	return c.PacketConn.WriteTo(b, a)
}

// TestSalamanderInterop: salamander-compat is byte-compatible with
// sing-quic's SalamanderPacketConn (§4.3).
func TestSalamanderInterop(t *testing.T) {
	exchange(t, shaped(t, "salamander-compat", udp(t)), hysteria2.NewSalamanderConn(udp(t), secret))
	exchange(t, hysteria2.NewSalamanderConn(udp(t), secret), shaped(t, "salamander-compat", udp(t)))
}

// TestGeckoInterop: gecko-compat fragments and reassembles the way
// sing-quic's GeckoPacketConn does (§4.4).
func TestGeckoInterop(t *testing.T) {
	exchange(t, shaped(t, "gecko-compat", udp(t)), hysteria2.NewGeckoConn(udp(t), secret, 512, 1200))
	exchange(t, hysteria2.NewGeckoConn(udp(t), secret, 512, 1200), shaped(t, "gecko-compat", udp(t)))
}

func key(seed string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(seed))
	return ed25519.NewKeyFromSeed(s[:])
}

func echo(conn net.Conn, _ string) { io.Copy(conn, conn) }

// hy2Echo runs hysteria2 through warren's transport/hy2 and checks a 35 KB
// echo survives.
func hy2Echo(t *testing.T, srvOpts, cliOpts hy2.Options) {
	t.Helper()
	sc, cc := udp(t), udp(t)
	srvOpts.Password, cliOpts.Password = "pw", "pw"
	srv, err := hy2.Serve(context.Background(), sc, key("server"), srvOpts, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pub := [32]byte(key("server").Public().(ed25519.PublicKey))
	cl, err := hy2.Dial(context.Background(), cc, sc.LocalAddr().(*net.UDPAddr).AddrPort(), pub, cliOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := cl.DialConn(ctx, "echo:1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := bytes.Repeat([]byte("glamour "), 4500)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo: %v", err)
	}
}

// TestHysteria2OverGlamour adopts glamour exactly as warren would, through
// hy2.Options.Shaper, for every framing spec.
func TestHysteria2OverGlamour(t *testing.T) {
	for _, name := range []string{"utp-bt", "salamander-compat", "gecko-compat", "webrtc-dtls", "h3-tagged"} {
		t.Run(name, func(t *testing.T) {
			o := hy2.Options{Shaper: &glamour.Shaper{Program: program(t, name)}, ObfsKey: secret}
			hy2Echo(t, o, o)
		})
	}
}

// TestStockCompatible: a stock_compatible spec on one end interoperates
// with sing-quic's native obfs on the other, so lantern-cloud can keep stock
// inbounds for these tracks (§2).
func TestStockCompatible(t *testing.T) {
	g := hy2.Options{Shaper: &glamour.Shaper{Program: program(t, "salamander-compat")}, ObfsKey: secret}
	stock := hy2.Options{Obfs: hy2.ObfsSalamander, ObfsKey: secret}
	t.Run("glamour client, stock server", func(t *testing.T) { hy2Echo(t, stock, g) })
	t.Run("stock client, glamour server", func(t *testing.T) { hy2Echo(t, g, stock) })
	t.Run("utp-bt vs utpshape", func(t *testing.T) {
		u := hy2.Options{Obfs: hy2.ObfsUTP, ObfsKey: secret}
		gu := hy2.Options{Shaper: &glamour.Shaper{Program: program(t, "utp-bt")}, ObfsKey: secret}
		hy2Echo(t, u, gu)
		hy2Echo(t, gu, u)
	})
}

// preludes returns the datagrams a client flow sends before an Initial.
func preludes(t *testing.T, name string) [][]byte {
	f, err := program(t, name).NewFlow(glamour.Env{Role: glamour.RoleClient})
	if err != nil {
		t.Fatal(err)
	}
	var b glamour.Batch
	ini := initial(1252)
	ini[5], ini[14], ini[23] = 8, 8, 0
	binary.BigEndian.PutUint16(ini[24:], uint16(1252-26)|0x4000)
	if err := f.Encode(&b, ini, 1); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, d := range b.Datagrams()[:b.Len()-1] {
		out = append(out, append([]byte(nil), d.B...))
	}
	return out
}

// TestPreludesAgainstStockServer sends each client_only spec's preludes to a
// stock hysteria2 server. The junk spec must draw no reply
// (TestStockServerNeverAnswersJunk); the quicprelude default draws Version
// Negotiation, as any QUIC server's would (the §4.2 note).
func TestPreludesAgainstStockServer(t *testing.T) {
	sc := udp(t)
	srv, err := hy2.Serve(context.Background(), sc, key("server"), hy2.Options{Obfs: hy2.ObfsNone, Password: "pw"}, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	answered := func(d []byte) bool {
		c, err := net.DialUDP("udp4", nil, sc.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(d)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = c.Read(make([]byte, 2048))
		return err == nil
	}
	for i := 0; i < 20; i++ {
		for _, d := range preludes(t, "pre-initial-junk") {
			if answered(d) {
				t.Fatalf("stock server answered %d-byte junk", len(d))
			}
		}
	}
	pre := preludes(t, "quicprelude-default")
	if len(pre) != 1 {
		t.Fatalf("%d preludes", len(pre))
	}
	if !answered(pre[0]) {
		t.Fatal("stock server stayed silent for a full-size reserved-version Initial; §4.2 expects Version Negotiation")
	}

	// The §4.2 way out: a glamour inbound with the same spec keeps the
	// prelude from quic-go, so the same datagram draws nothing.
	gc := udp(t)
	gsrv, err := hy2.Serve(context.Background(), gc, key("server"),
		hy2.Options{Shaper: &glamour.Shaper{Program: program(t, "quicprelude-default"), Role: glamour.RoleServer}, Password: "pw"}, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer gsrv.Close()
	sc = gc
	if answered(pre[0]) {
		t.Fatal("glamour inbound let quic-go answer the prelude with Version Negotiation")
	}
}

// TestTransportKnobs applies a spec's transport section to hysteria2 the way
// an outbound would (here through warren's options): receive windows and
// Brutal rates chosen by the spec, not by client code.
func TestTransportKnobs(t *testing.T) {
	p, err := glamour.CompileJSON([]byte(`{
		"shaping": 1, "name": "utp-tuned",
		"key": { "kdf": "sha256-prefix", "info": "warren/utpshape/v1 " },
		"outer": "utp",
		"framing": { "stages": [
			{ "header": [
				{ "name": "type", "bits": 4, "kind": "message" }, { "name": "ver", "bits": 4, "kind": "const", "value": 1 },
				{ "name": "ext", "bytes": 1, "kind": "const", "value": 0 }, { "name": "conn_id", "bytes": 2, "kind": "conn_id" },
				{ "name": "ts", "bytes": 4, "kind": "timestamp", "unit": "us" }, { "name": "ts_diff", "bytes": 4, "kind": "echo_delta", "of": "ts" },
				{ "name": "wnd", "bytes": 4, "kind": "const", "value": 1048576 },
				{ "name": "seq", "bytes": 2, "kind": "counter", "start": "random" }, { "name": "ack", "bytes": 2, "kind": "echo", "of": "seq" } ],
			  "messages": { "data": { "value": 0, "payload": true }, "state": { "value": 2 }, "syn": { "value": 4, "conn_id": "recv" } },
			  "conn_id": { "initiator_recv": "random", "send": "recv+1" },
			  "handshake": { "initiator": [{ "send": "syn", "before": "first_data" }], "responder": [{ "on": "syn", "reply": "state" }], "adopt_on": "data" } },
			{ "cipher": "aes-256-ctr", "iv": { "header_bytes": [[2, 12], [16, 18]], "block_counter": 4 } } ] },
		"transport": { "quic": { "stream_receive_window": 524288, "connection_receive_window": 1048576 },
		               "up_mbps": 200, "down_mbps": 200 }
	}`), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(false)
	if !tr.SendSet || !tr.ReceiveSet || tr.StreamReceiveWindow != 512<<10 {
		t.Fatalf("transport %+v", tr)
	}
	o := hy2.Options{
		Shaper: &glamour.Shaper{Program: p}, ObfsKey: secret,
		StreamWindow: tr.StreamReceiveWindow, ConnWindow: tr.ConnectionReceiveWindow,
		SendBPS: tr.SendBPS, ReceiveBPS: tr.ReceiveBPS,
	}
	hy2Echo(t, o, o)
}
