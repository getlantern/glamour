package interop

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/sagernet/quic-go"
)

// rulesSpec uses every G1 action on quic.datagram, plus a timer rule.
const rulesSpec = `{"shaping":1,"name":"rules-interop","rules":[
	{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},
	 "do":[{"inject":{"count":{"uniform":[1,3]},"size":{"uniform":[40,200]},"content":{"random":{}}}}]},
	{"on":{"unit":"quic.datagram","dir":"out","where":{"nth":[2,6]}},
	 "do":[{"duplicate":{},"branches":[[],[{"delay":{"ms":{"uniform":[1,5]}}}]]}]},
	{"on":{"unit":"quic.datagram","dir":"out","where":{"every_packets":7},"p":50},
	 "do":[{"choose":[{"weight":1,"do":[{"drop":{}}]},
	                  {"weight":1,"do":[{"inject":{"at":"after","size":30,"content":{"random":{}}}}]}]}]},
	{"on":{"periodic_ms":1000,"while_active_ms":3000},
	 "do":[{"inject":{"size":24,"content":{"random":{}}}}]}]}`

// TestRulesAgainstStockQUIC runs a handshake and echo through rules that
// inject, duplicate, delay and drop datagrams, against a stock quic-go
// server.
func TestRulesAgainstStockQUIC(t *testing.T) {
	prog, err := glamour.CompileJSON([]byte(rulesSpec), glamour.CompileOptions{Strict: true})
	if err != nil {
		t.Fatal(err)
	}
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
	hints := prog.QUICHints(false)
	var total wireStats
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		for seed := byte(0); seed < 6; seed++ {
			// The first dial of each version stays open past the timer.
			st := dialRules(t, prog, ln.Addr(), v, seed, hints.InitialPacketSize, seed == 0)
			if st.opening == 0 {
				t.Fatalf("%v seed %d: nothing injected at flow start", v, seed)
			}
			total.add(st)
		}
	}
	t.Logf("%+v", total)
	if total.copies == 0 || total.dropped == 0 || total.after == 0 || total.timer == 0 {
		t.Fatalf("a rule never fired: %+v", total)
	}
}

// TestInitialPlusRulesAgainstStockQUIC: rules see the rewritten Initial
// and inject before it, and the handshake still completes.
func TestInitialPlusRulesAgainstStockQUIC(t *testing.T) {
	spec, err := glamour.BuiltinJSON("initial-split")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(spec, &m); err != nil {
		t.Fatal(err)
	}
	m["rules"] = json.RawMessage(`[{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},"do":[{"inject":{"size":40,"content":{"random":{}}}}]}]`)
	spec, _ = json.Marshal(m)
	prog, err := glamour.CompileJSON(spec, glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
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
	t.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		for seed := byte(0); seed < 4; seed++ {
			st := dialRules(t, prog, ln.Addr(), v, seed, prog.QUICHints(false).InitialPacketSize, false)
			if st.opening == 0 || len(st.wire) < 2 || len(st.wire[0]) != 40 {
				t.Fatalf("%v seed %d: the flow didn't open with the injected datagram", v, seed)
			}
			// The rewritten Initial after it is intact and still cut.
			if n := len(cryptoFrames(t, v, st.wire[1])); n < 2 {
				t.Fatalf("%v seed %d: %d CRYPTO frames in the first Initial", v, seed, n)
			}
		}
	}
}

// initialRulesSpec uses every quic.initial action, plus a datagram rule
// that sees the rewritten Initial.
const initialRulesSpec = `{"shaping":1,"name":"initial-rules-interop","rules":[
	{"on":{"unit":"quic.initial","dir":"out","where":{"carries":"client_hello"}},
	 "do":[{"split":{"field":"crypto","pieces":{"uniform":[2,4]},"at":["tls.sni.middle"]}},
	       {"choose":[{"weight":1,"do":[{"reorder":{"field":"crypto","order":"shuffle"}},
	                                    {"insert":{"frame":"ping","count":{"uniform":[0,2]}}}]},
	                  {"weight":1,"do":[{"reorder":{"field":"frames","order":"reverse"}},
	                                    {"pad":{"lead":{"uniform":[0,16]},"between":{"uniform":[0,8]}}},
	                                    {"encode":{"field":"crypto.offset","width":{"uniform":[1,4]}}},
	                                    {"encode":{"field":"crypto.length","width":{"uniform":[1,4]}}}]}]}]},
	{"on":{"unit":"quic.datagram","dir":"out","where":{"flow_start":true}},
	 "do":[{"inject":{"size":40,"content":{"random":{}}}}]}]}`

// TestInitialRulesAgainstStockQUIC: quic.initial rules cut, reorder, pad
// and re-encode the first Initial, and a stock quic-go server completes
// every handshake and echo.
func TestInitialRulesAgainstStockQUIC(t *testing.T) {
	prog, err := glamour.CompileJSON([]byte(initialRulesSpec), glamour.CompileOptions{Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if prog.Class() != glamour.ClientOnly || prog.Level() != 3 {
		t.Fatalf("class %v, level %d", prog.Class(), prog.Level())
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
	size := prog.QUICHints(false).InitialPacketSize
	// quic-go scrambles its ClientHello into several CRYPTO frames with
	// PINGs and PADDING among them by default; without scrambling it
	// writes one frame, so the cut is the rule's.
	for _, scramble := range []bool{true, false} {
		if !scramble {
			t.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
		}
		for _, v := range []quic.Version{quic.Version1, quic.Version2} {
			for seed := byte(0); seed < 8; seed++ {
				st := dialRules(t, prog, ln.Addr(), v, seed, size, false)
				if len(st.wire) < 2 || len(st.wire[0]) != 40 {
					t.Fatalf("%v seed %d: the flow didn't open with the injected datagram", v, seed)
				}
				if len(st.wire[1]) > 1232 {
					t.Fatalf("%v seed %d: the rewritten Initial is %d bytes", v, seed, len(st.wire[1]))
				}
				if n := len(cryptoFrames(t, v, st.wire[1])); n < 2 {
					t.Fatalf("%v seed %d: %d CRYPTO frames in the first Initial", v, seed, n)
				}
				if st.opening < 2 {
					// The injected datagram, and an Initial that isn't
					// the one quic-go wrote.
					t.Fatalf("%v seed %d scramble %v: the first Initial went out as quic-go wrote it", v, seed, scramble)
				}
			}
		}
	}
}

// wireStats compares what quic-go wrote with what went on the wire.
type wireStats struct {
	opening, copies, dropped, after, timer int
	wire                                   [][]byte
}

func (w *wireStats) add(o wireStats) {
	w.opening += o.opening
	w.copies += o.copies
	w.dropped += o.dropped
	w.after += o.after
	w.timer += o.timer
}

func compareWire(in, out [][]byte) wireStats {
	var st wireStats
	left := map[string]int{}
	for _, d := range in {
		left[string(d)]++
	}
	seen := map[string]int{}
	for _, d := range out {
		k := string(d)
		switch {
		case left[k] > 0:
			left[k]--
			seen[k]++
		case seen[k] > 0:
			st.copies++
		case len(d) == 24:
			st.timer++
		case len(d) == 30:
			st.after++
		default:
			st.opening++
		}
	}
	for _, n := range left {
		st.dropped += n
	}
	return st
}

func dialRules(t *testing.T, prog *glamour.Program, srv net.Addr, v quic.Version, seed byte, size uint16, linger bool) wireStats {
	t.Helper()
	raw, err := net.DialUDP("udp4", nil, srv.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wire := &recorder{Conn: raw}
	s := [32]byte{seed, 0x5e}
	gc, err := prog.WrapConn(wire, glamour.Env{Role: glamour.RoleClient, Seed: &s})
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	pc := &connPacketConn{Conn: gc, peer: srv}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, pc, srv,
		&tls.Config{InsecureSkipVerify: true, ServerName: "example.com", NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{v}, InitialPacketSize: size, DisablePathMTUDiscovery: true})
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
	if linger {
		time.Sleep(1300 * time.Millisecond)
	}
	pc.rec.mu.Lock()
	ws := compareWire(pc.rec.out, wire.sent())
	ws.wire = wire.sent()
	pc.rec.mu.Unlock()
	return ws
}

// TestEngineRulesNeedNormalizer is TestInitialDecoyNeedsNormalizer for
// quic.initial rules: a stock quic-go server closes the connection on each
// engine form, and the same server behind glamour's inbound, which
// normalizes Initials, completes every handshake.
func TestEngineRulesNeedNormalizer(t *testing.T) {
	rule := func(do string) *glamour.Program {
		t.Helper()
		p, err := glamour.CompileJSON([]byte(`{"shaping":1,"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":`+do+`}]}`), glamour.CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if p.Class() != glamour.Engine || p.Level() != 4 {
			t.Fatalf("%s: %v at level %d", do, p.Class(), p.Level())
		}
		return p
	}
	specs := map[string]*glamour.Program{
		"fake ACK":      rule(`[{"insert":{"frame":"ack","largest":{"uniform":[65536,16777215]},"ranges":{"uniform":[0,2]}}}]`),
		"decoy":         rule(`[{"insert":{"frame":"crypto","offset":{"uniform":[8192,12288]},"size":{"uniform":[1,8]}}}]`),
		"reserved bits": rule(`[{"tamper":{"field":"header.reserved_bits","value":{"uniform":[1,3]}}}]`),
		"all, with client_only steps": rule(`[{"insert":{"frame":"ack","largest":70000}},{"split":{"field":"crypto","pieces":2}},
			{"insert":{"frame":"crypto","offset":9000,"size":4,"fill":"zero","at":"after_crypto"}},{"tamper":{"field":"header.reserved_bits","op":"xor","value":2}},
			{"reorder":{"field":"frames","order":"shuffle"}}]`),
	}
	t.Run("stock server rejects", func(t *testing.T) {
		stock := echoServer(t, udp(t))
		for name, p := range specs {
			for seed := byte(0); seed < 4; seed++ {
				err := dialEcho(t, p, stock.Addr(), quic.Version1, seed, 2*time.Second)
				if seed == 0 {
					t.Logf("%s: %v", name, err)
				}
				if err == nil {
					t.Fatalf("%s seed %d: a stock server accepted it; the rule wouldn't need to be engine class", name, seed)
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
			}
		}
	})
}
