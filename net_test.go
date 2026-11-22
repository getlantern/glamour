package glamour

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func listen(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func dial(t testing.TB, to net.Addr) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, to.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestSockets runs every spec through the real adapters: a client Conn on a
// connected socket against a server PacketConn, in both directions.
func TestSockets(t *testing.T) {
	for _, name := range BuiltinNames() {
		t.Run(name, func(t *testing.T) {
			p := mustBuiltin(t, name)
			raw := listen(t)
			srv, err := p.WrapPacketConn(raw, Env{Key: testKey, Role: RoleServer}, ServerLimits{})
			if err != nil {
				t.Fatal(err)
			}
			cli, err := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey, Role: RoleClient})
			if err != nil {
				t.Fatal(err)
			}
			if p.HasFraming() && !cli.DontFragment() {
				t.Log("Don't Fragment not available on this platform")
			}
			buf := make([]byte, 4096)
			for _, pkt := range testPackets() {
				if _, err := cli.Write(pkt); err != nil {
					t.Fatal(err)
				}
				srv.SetReadDeadline(time.Now().Add(2 * time.Second))
				var n int
				var from net.Addr
				for {
					n, from, err = srv.ReadFrom(buf)
					if err != nil {
						t.Fatalf("server read of %d bytes: %v", len(pkt), err)
					}
					if p.HasFraming() || bytes.Equal(buf[:n], pkt) {
						break // client_only servers also see the preludes
					}
				}
				if !bytes.Equal(buf[:n], pkt) {
					t.Fatalf("server got %d bytes, want %d", n, len(pkt))
				}
				if _, err := srv.WriteTo(pkt, from); err != nil {
					t.Fatal(err)
				}
				cli.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err = cli.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], pkt) {
					t.Fatalf("client read: %d bytes, %v", n, err)
				}
			}
			cli.Close()
		})
	}
}

// TestNoStateBeforeValidation sends garbage and wrong-key datagrams to a
// server: none may create peer state or draw a reply.
func TestNoStateBeforeValidation(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	attacker := dial(t, raw.LocalAddr())
	impostor, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: []byte("not the key")})
	for i := 0; i < 200; i++ {
		attacker.Write(bytes.Repeat([]byte{byte(i)}, 20+i))
		impostor.Write(shortHeader(100+i, byte(i)))
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.Stats().TagFail.Load()+srv.Stats().Malformed.Load() < 400 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	s := srv.Stats()
	if s.PeersActive.Load() != 0 || s.Replies.Load() != 0 || s.OK.Load() != 0 {
		t.Fatalf("garbage created %d peers, %d replies, %d accepted", s.PeersActive.Load(), s.Replies.Load(), s.OK.Load())
	}
	attacker.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := attacker.Read(make([]byte, 100)); err == nil {
		t.Fatalf("server answered garbage with %d bytes", n)
	}
	srv.Close()
}

// TestMimicReplies checks the uTP spec answers a valid SYN only when mimic
// is enabled, never with more bytes than the SYN, and within the rate limit.
func TestMimicReplies(t *testing.T) {
	p := mustBuiltin(t, "utp-bt")
	syn := func(c *net.UDPConn) {
		// A client's first write is a SYN followed by data.
		cl, _ := p.WrapConn(c, Env{Key: testKey})
		cl.Write(shortHeader(50, 1))
	}
	for _, mimic := range []bool{false, true} {
		raw := listen(t)
		srv, _ := p.WrapPacketConn(raw, Env{Key: testKey, Role: RoleServer}, ServerLimits{Mimic: mimic})
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := srv.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
		c := dial(t, raw.LocalAddr())
		syn(c)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		if mimic && (err != nil || n != 20 || buf[0]>>4 != 2) {
			t.Fatalf("mimic: got %d bytes (%v), want a 20-byte ST_STATE", n, err)
		}
		if !mimic && err == nil {
			t.Fatal("silent server answered a SYN")
		}
		srv.Close()
	}
	// Rate limit: a flood of SYNs from one IP draws at most the burst.
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey, Role: RoleServer}, ServerLimits{Mimic: true})
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 50; i++ {
		syn(dial(t, raw.LocalAddr()))
	}
	time.Sleep(300 * time.Millisecond)
	if r := srv.Stats().Replies.Load(); r > replyRatePerSec+2 {
		t.Fatalf("%d replies to one source in under a second", r)
	}
	srv.Close()
}

func TestPeerTableBounded(t *testing.T) {
	p := mustBuiltin(t, "salamander-compat")
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{MaxPeers: 32})
	for i := 0; i < 200; i++ {
		srv.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(10000+i))))
	}
	if n := srv.Stats().PeersActive.Load(); n > 32 {
		t.Fatalf("%d peers in a table capped at 32", n)
	}
	if srv.Stats().Evicted.Load() == 0 {
		t.Fatal("no evictions")
	}
}

func TestDeadShaper(t *testing.T) {
	sh := &Shaper{Program: mustBuiltin(t, "utp-bt")}
	pc := sh.Wrap(listen(t), nil) // no key
	if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err == nil {
		t.Fatal("dead socket wrote")
	}
	if sh.Overhead() != 20 {
		t.Fatal("overhead")
	}
}

// echoTarget is a stand-in masquerade target: a UDP server that answers
// every datagram with reply(d).
func echoTarget(t *testing.T, reply func([]byte) []byte) *net.UDPConn {
	tc := listen(t)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := tc.ReadFrom(buf)
			if err != nil {
				return
			}
			tc.WriteTo(reply(buf[:n]), from)
		}
	}()
	return tc
}

func masqConfig(target net.Addr) *MasqueradeConfig {
	return &MasqueradeConfig{
		Server: target.String(), AllowPrivate: true, NewFlowsPerSource: 1000, Burst: 1000,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
}

func TestMasquerade(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	target := echoTarget(t, func(d []byte) []byte { return append([]byte("site:"), d...) })
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	served := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			served <- append([]byte(nil), buf[:n]...)
			srv.WriteTo(buf[:n], from)
		}
	}()

	// A prober gets the target's replies, never the proxy.
	probe := dial(t, raw.LocalAddr())
	probe.Write([]byte("probe-1 hello"))
	probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := probe.Read(buf)
	if err != nil || string(buf[:n]) != "site:probe-1 hello" {
		t.Fatalf("probe got %q, %v", buf[:n], err)
	}
	// The flow stays forwarded even if it later sends a valid datagram.
	cl, _ := p.WrapConn(probe, Env{Key: testKey})
	cl.Write(shortHeader(200, 7))
	select {
	case <-served:
		t.Fatal("a forwarded flow was promoted to served")
	case <-time.After(300 * time.Millisecond):
	}

	// A real client on its own port is served.
	real, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey})
	pkt := shortHeader(300, 9)
	real.Write(pkt)
	select {
	case got := <-served:
		if !bytes.Equal(got, pkt) {
			t.Fatal("served payload differs")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("real client not served")
	}
	real.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := real.Read(buf); err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("real client echo: %v", err)
	}
	if s := srv.Stats(); s.MasqFlowOpen.Load() != 1 || s.Preludes.Load() != 1 {
		t.Fatalf("flows opened %d, preludes %d", s.MasqFlowOpen.Load(), s.Preludes.Load())
	}
}

// TestMasqueradeAmplificationBudget: before the client proves it can
// receive, the relay sends it at most 3× the bytes it sent.
func TestMasqueradeAmplificationBudget(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	big := bytes.Repeat([]byte{0x55}, 1000)
	target := echoTarget(t, func([]byte) []byte { return big })
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	spoof := dial(t, raw.LocalAddr())
	sent := 0
	for i := 0; i < 5; i++ {
		d := bytes.Repeat([]byte{byte(i)}, 100)
		spoof.Write(d)
		sent += len(d)
	}
	got := 0
	buf := make([]byte, 2048)
	for {
		spoof.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := spoof.Read(buf)
		if err != nil {
			break
		}
		got += n
	}
	if got > 3*sent {
		t.Fatalf("relayed %d bytes to an unvalidated client that sent %d", got, sent)
	}
	if srv.Stats().MasqBudgetDrop.Load() == 0 {
		t.Fatal("budget never applied")
	}
}

func TestMasqueradeRefused(t *testing.T) {
	if _, err := mustBuiltin(t, "utp-bt").WrapPacketConn(listen(t), Env{Key: testKey}, ServerLimits{Masquerade: &MasqueradeConfig{Server: "x:443"}}); err == nil {
		t.Fatal("untagged spec accepted masquerade")
	}
	cfg := &MasqueradeConfig{Server: "localhost:443"}
	if _, err := mustBuiltin(t, "h3-tagged").WrapPacketConn(listen(t), Env{Key: testKey}, ServerLimits{Masquerade: cfg}); err == nil {
		t.Fatal("loopback target accepted")
	}
}

// TestMasqueradeRefusesReplay: a captured opening datagram replayed from
// another address, or one with a stale timestamp, is forwarded to the
// target, not served (§5.1, §15 q2).
func TestMasqueradeRefusesReplay(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	target := echoTarget(t, func(d []byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	opening := func(e Env) []byte {
		f, err := p.NewFlow(e)
		if err != nil {
			t.Fatal(err)
		}
		var b Batch
		f.Encode(&b, shortHeader(100, 1), 0)
		return append([]byte(nil), b.d[0].B...) // the tagged prelude
	}
	forwarded := func(d []byte) bool {
		c := dial(t, raw.LocalAddr())
		c.Write(d)
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := c.Read(make([]byte, 64))
		return err == nil && n == 4
	}
	fresh := opening(Env{Key: testKey, Role: RoleClient})
	if forwarded(fresh) {
		t.Fatal("a fresh opening datagram was forwarded")
	}
	if !forwarded(fresh) {
		t.Fatal("a replayed opening datagram was served")
	}
	stale := opening(Env{Key: testKey, Role: RoleClient, Clock: func() int64 { return 0 }, WallStart: time.Now().Add(-time.Hour).UnixNano()})
	if !forwarded(stale) {
		t.Fatal("an hour-old opening datagram was served")
	}
}

// TestVersionNegotiationDoesNotValidate: a Version Negotiation packet
// echoes the client's chosen ID, so it must not count as a target-issued
// connection ID.
func TestVersionNegotiationDoesNotValidate(t *testing.T) {
	f := &fwdFlow{}
	vn := []byte{0x80, 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 9, 9, 9, 9, 0, 0, 0, 1}
	f.recordIssuedCID(vn)
	probe := []byte{0xc0, 0, 0, 0, 1, 4, 9, 9, 9, 9, 0}
	if f.matchesIssuedCID(probe) {
		t.Fatal("an ID echoed by Version Negotiation validated the flow")
	}
	v1 := append([]byte(nil), vn...)
	v1[4] = 1
	f.recordIssuedCID(v1)
	if !f.matchesIssuedCID(probe) {
		t.Fatal("an ID the target issued in a v1 packet did not validate")
	}
}
