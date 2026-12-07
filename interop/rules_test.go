package interop

import (
	"bytes"
	"context"
	"crypto/tls"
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
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		for seed := byte(0); seed < 6; seed++ {
			in, out := dialRules(t, prog, ln.Addr(), v, seed, hints.InitialPacketSize)
			if out <= in {
				t.Fatalf("%v seed %d: %d datagrams from quic-go, %d on the wire; the rules added none", v, seed, in, out)
			}
		}
	}
}

func dialRules(t *testing.T, prog *glamour.Program, srv net.Addr, v quic.Version, seed byte, size uint16) (in, out int) {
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
	pc.rec.mu.Lock()
	in, out = len(pc.rec.out), len(wire.sent())
	pc.rec.mu.Unlock()
	return in, out
}
