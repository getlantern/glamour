package glamour

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMasqueradeForwardsReplayedData: a client's data datagram, captured
// after its flow was served and replayed from another address, is forwarded
// to the target. Only an opener prelude may open a flow.
func TestMasqueradeForwardsReplayedData(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	target := echoTarget(t, func([]byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, err := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	served := make(chan struct{}, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
			served <- struct{}{}
		}
	}()
	f, _ := p.NewFlow(Env{Key: testKey, Role: RoleClient})
	var b Batch
	f.Encode(&b, shortHeader(100, 1), 0)
	prelude, first := bytes.Clone(b.d[0].B), bytes.Clone(b.d[1].B)
	b.Reset()
	f.Encode(&b, shortHeader(100, 2), 0)
	second := bytes.Clone(b.d[0].B)

	legit := dial(t, raw.LocalAddr())
	legit.Write(prelude)
	legit.Write(first)
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("legitimate client not served")
	}
	prober := dial(t, raw.LocalAddr())
	prober.Write(second)
	prober.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := prober.Read(make([]byte, 16)); err != nil || n != 4 {
		t.Fatalf("replayed data datagram was not forwarded (%v)", err)
	}
	select {
	case <-served:
		t.Fatal("replayed data datagram was served")
	default:
	}
}

func TestMasqueradeNeedsLongLivedTimestamp(t *testing.T) {
	b, _ := BuiltinJSON("h3-tagged")
	js := strings.ReplaceAll(string(b), `"unit": "s"`, `"unit": "ms"`)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Masquerade() {
		t.Fatal("a 32-bit millisecond timestamp, which wraps every 49 days, allowed masquerade")
	}
	noOpener := strings.Replace(string(b), `"when": "flow_start"`, `"when": { "every_packets": 10 }`, 1)
	if p, err := CompileJSON([]byte(noOpener), CompileOptions{}); err != nil || p.Masquerade() {
		t.Fatalf("masquerade allowed without a flow_start opener (%v)", err)
	}
}

func TestNonceMustVary(t *testing.T) {
	spec := func(ctr, iv string) string {
		return `{"shaping":1,"key":{"kdf":"hkdf-sha256"},"framing":{"stages":[{"header":[` + ctr +
			`]},{"cipher":"aes-256-ctr","iv":{"header_bytes":` + iv + `,"block_counter":4}}]}}`
	}
	bad := map[string]string{
		"step zero":       spec(`{"name":"n","bytes":4,"kind":"counter","step":0}`, `[0,4]`),
		"high bytes only": spec(`{"name":"n","bytes":8,"kind":"counter"}`, `[0,4]`),
		"even step":       spec(`{"name":"n","bytes":4,"kind":"counter","step":256}`, `[0,4]`),
		"same every flow": spec(`{"name":"n","bytes":8,"kind":"counter"}`, `[0,8]`),
	}
	for name, js := range bad {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	good := map[string]string{
		"low bytes":     spec(`{"name":"n","bytes":8,"kind":"counter","start":"random"}`, `[4,8]`),
		"little endian": spec(`{"name":"n","bytes":8,"kind":"counter","start":"random","le":true}`, `[0,4]`),
	}
	for name, js := range good {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestNestedDatagramLength: a length-of-datagram field in an inner stage
// counts that stage, which is what its decoder sees.
func TestNestedDatagramLength(t *testing.T) {
	js := `{"shaping":1,"framing":{"stages":[
		{"pad":{"wire_size":{"uniform":[200,400]}},"header":[{"bytes":2,"kind":"length","of":"datagram"},{"bytes":2,"kind":"length","of":"padding"}]},
		{"header":[{"bytes":1,"kind":"const","value":7},{"bytes":2,"kind":"length","of":"datagram","adjust":3}]}]}}`
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	for _, n := range []int{50, 300, 1200} {
		got, _ := pr.send(t, shortHeader(n, 4))
		if len(got) != 1 || len(got[0]) != n {
			t.Fatalf("%d-byte packet did not round-trip", n)
		}
	}
}

func TestTriggerBounds(t *testing.T) {
	for _, js := range []string{
		`{"shaping":1,"prelude":[{"when":{"periodic_ms":9223372036855,"while_active_ms":1000},"content":{"stun_binding_request":{}}}]}`,
		`{"shaping":1,"prelude":[{"when":{"after_idle_ms":9223372036855},"content":{"stun_binding_request":{}}}]}`,
		`{"shaping":1,"prelude":[{"when":{"every_packets":9223372036855},"content":{"stun_binding_request":{}}}]}`,
	} {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("compiled: %s", js)
		}
	}
}

func TestProgramImmutable(t *testing.T) {
	s := mustParse(t, "utp-bt")
	p, err := Compile(s, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.Framing.Stages[1].IV.HeaderBytes[0] = [2]int{0, 400}
	pr := newPair(t, p)
	if got, _ := pr.send(t, shortHeader(100, 1)); len(got) != 1 {
		t.Fatal("mutating the spec after compiling changed the program")
	}
	tp, err := CompileJSON([]byte(`{"shaping":1,"transport":{"chrome_parrot":true}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, set := tp.Transport(false).ChromeParrot.Get(); !v || !set {
		t.Fatal("chrome_parrot lost")
	}
	// Transport is returned by value, so callers can't reach into the
	// program, as long as it holds no reference types. Guard that.
	var hasRef func(reflect.Type) bool
	hasRef = func(rt reflect.Type) bool {
		switch rt.Kind() {
		case reflect.Pointer, reflect.UnsafePointer, reflect.Slice, reflect.Map, reflect.Interface, reflect.Func, reflect.Chan:
			return true
		case reflect.Array:
			return hasRef(rt.Elem())
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				if hasRef(rt.Field(i).Type) {
					return true
				}
			}
		}
		return false
	}
	if hasRef(reflect.TypeOf(Transport{})) {
		t.Fatal("Transport holds a reference type; Program.Transport must clone it")
	}
	if v, set := Opt(7).Get(); v || set {
		t.Fatal("an invalid Opt reads as set")
	}
}

// blockingConn is a net.Conn whose Write blocks until Close.
type blockingConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (b *blockingConn) Write(p []byte) (int, error) { <-b.closed; return 0, errors.New("closed") }
func (b *blockingConn) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestCloseUnblocksWrite(t *testing.T) {
	bc := &blockingConn{Conn: dial(t, listen(t).LocalAddr()), closed: make(chan struct{})}
	c, err := mustBuiltin(t, "utp-bt").WrapConn(bc, Env{Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	go c.Write(shortHeader(100, 1))
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung behind a blocked write")
	}
}

// TestConcurrentReads runs two readers on one Conn; the race detector
// catches a shared receive buffer.
func TestConcurrentReads(t *testing.T) {
	p := mustBuiltin(t, "salamander-compat")
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{})
	cli, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey})
	cli.Write(shortHeader(10, 1))
	buf := make([]byte, 2048)
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	const total = 200
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := 0
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 2048)
			for {
				cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, err := cli.Read(b)
				if err != nil {
					return
				}
				if !bytes.Equal(b[:n], shortHeader(300, byte(b[1]))) {
					t.Error("corrupted payload")
				}
				mu.Lock()
				got++
				mu.Unlock()
			}
		}()
	}
	for i := 0; i < total; i++ {
		srv.WriteTo(shortHeader(300, byte(i)), from)
	}
	wg.Wait()
	if got == 0 {
		t.Fatal("no reads")
	}
}

// TestPassthroughDropsUnknownVersions: an engine inbound running a
// client_only spec keeps quicprelude's invalid Initials, and junk, from
// quic-go, so it never answers them with Version Negotiation (§4.2).
func TestPassthroughDropsUnknownVersions(t *testing.T) {
	p := mustBuiltin(t, "quicprelude-default")
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{}, ServerLimits{})
	cli, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{})
	ini := quicInitial(1252)
	cli.Write(ini)
	buf := make([]byte, 2048)
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], ini) {
		t.Fatalf("first datagram delivered was not the Initial (%v)", err)
	}
	if srv.Stats().Preludes.Load() != 1 {
		t.Fatalf("preludes counted %d", srv.Stats().Preludes.Load())
	}
}

// TestUTPHeaderSemantics checks the uTP fields carry their meaning across a
// conversation, not just bytes a lenient receiver ignores: sequence numbers
// increment, acks echo the peer, connection IDs pair up, and the timestamp
// difference reflects elapsed time.
func TestUTPHeaderSemantics(t *testing.T) {
	p := mustBuiltin(t, "utp-bt")
	pr := newPair(t, p)
	hdr := func(d []byte) (typ byte, conn, seq, ack uint16, ts, diff uint32) {
		return d[0] >> 4, binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[16:]), binary.BigEndian.Uint16(d[18:]),
			binary.BigEndian.Uint32(d[4:]), binary.BigEndian.Uint32(d[8:])
	}
	_, dgs := pr.send(t, shortHeader(100, 1))
	if len(dgs) != 2 {
		t.Fatalf("first write: %d datagrams, want SYN + data", len(dgs))
	}
	st, synConn, synSeq, _, _, _ := hdr(dgs[0].B)
	dt, dataConn, dataSeq, _, ts1, _ := hdr(dgs[1].B)
	if st != 4 || dt != 0 || dataConn != synConn+1 || dataSeq != synSeq+1 {
		t.Fatalf("SYN type %d conn %d seq %d, data type %d conn %d seq %d", st, synConn, synSeq, dt, dataConn, dataSeq)
	}
	pr.clk.advance(5e6) // 5 ms
	var out Batch
	pr.s.Encode(&out, shortHeader(100, 2), pr.clk.now())
	_, srvConn, srvSeq, srvAck, _, srvDiff := hdr(out.d[0].B)
	if srvConn != synConn || srvAck != dataSeq {
		t.Fatalf("server data conn %d ack %d, want conn %d ack %d", srvConn, srvAck, synConn, dataSeq)
	}
	if srvDiff != 0 && srvDiff > 1e6 {
		t.Fatalf("ts_diff %d µs", srvDiff)
	}
	pr.c.Decode(bytes.Clone(out.d[0].B), pr.clk.now())
	_, dgs = pr.send(t, shortHeader(100, 3))
	_, _, seq3, ack3, ts3, _ := hdr(dgs[0].B)
	if seq3 != dataSeq+1 || ack3 != srvSeq || ts3-ts1 < 5000 {
		t.Fatalf("second client datagram seq %d ack %d (Δts %d µs)", seq3, ack3, ts3-ts1)
	}
}

func TestContentKinds(t *testing.T) {
	cases := map[string]func([]byte) bool{
		`{"hex":"deadbeef"}`: func(d []byte) bool { return bytes.Equal(d, []byte{0xde, 0xad, 0xbe, 0xef}) },
		`{"dns_query":{"names":["example.com"],"qtype":"HTTPS"}}`: func(d []byte) bool {
			return len(d) == 12+13+4 && d[12] == 7 && string(d[13:20]) == "example" &&
				binary.BigEndian.Uint16(d[25:]) == 65 && binary.BigEndian.Uint16(d[27:]) == 1
		},
		`{"utp_syn":{}}`: func(d []byte) bool { return len(d) == 20 && d[0] == 0x41 },
	}
	for content, ok := range cases {
		p, err := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":"flow_start","content":`+content+`}]}`), CompileOptions{})
		if err != nil {
			t.Fatalf("%s: %v", content, err)
		}
		_, dgs := newPair(t, p).send(t, shortHeader(50, 1))
		if len(dgs) != 2 || !ok(dgs[0].B) {
			t.Fatalf("%s: prelude %x", content, dgs[0].B)
		}
	}
}

func TestAfterIdle(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":{"after_idle_ms":1000},"content":{"utp_syn":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pr := newPair(t, p)
	count := func() int { _, d := pr.send(t, shortHeader(50, 1)); return len(d) }
	if count() != 1 {
		t.Fatal("fired on the first packet")
	}
	pr.clk.advance(500e6)
	if count() != 1 {
		t.Fatal("fired before the idle period")
	}
	pr.clk.advance(1500e6)
	if count() != 2 {
		t.Fatal("did not fire after the idle period")
	}
}

func TestDistributions(t *testing.T) {
	d, err := compileDist(&Dist{Normal: &NormalSpec{Mean: 900, SD: 150, Min: 600, Max: 1200}}, "x", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	r := newPRNG([32]byte{9})
	sum := 0.0
	for i := 0; i < 10000; i++ {
		v := d.sample(r, 0)
		if v < 600 || v > 1200 {
			t.Fatalf("normal sample %d outside its clamp", v)
		}
		sum += float64(v)
	}
	if mean := sum / 10000; mean < 880 || mean > 920 {
		t.Fatalf("normal mean %v", mean)
	}
	pf, _ := compileDist(&Dist{Uniform: &[2]int64{0, 1 << 30}, PerFlow: true}, "x", 2, false)
	a, b := pf.sample(r, 7), pf.sample(r, 7)
	if a != b {
		t.Fatal("per_flow resampled within a flow")
	}
	if pf.sample(r, 8) == a && pf.sample(r, 9) == a {
		t.Fatal("per_flow draws do not vary across flows")
	}
}

func TestUpMbpsAloneKeepsDownstream(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"transport":{"up_mbps":50}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(false)
	if !tr.SendSet || tr.ReceiveSet || tr.SendBPS != 50*bytesPerMbps {
		t.Fatalf("up_mbps alone: %+v", tr)
	}
}

func TestCompileRejectsUnworkableControl(t *testing.T) {
	cases := map[string]string{
		"narrow fragment index": `{"shaping":1,"framing":{"stages":[{"fragment":{"select":{"byte":0,"mask":128,"equals":128},"count":4,
			"header":[{"bits":4,"kind":"const","value":8},{"bits":1,"kind":"fragment_index"},{"bits":3,"kind":"fragment_count"},{"bytes":1,"kind":"counter","advance":"per_message"}],
			"reassembly":{"ttl_ms":1000,"max_per_peer":4,"max_total":16}}},{"header":[{"bytes":1,"kind":"random"}]}]}}`,
		"adopt_on carries recv": `{"shaping":1,"framing":{"stages":[{"header":[{"name":"t","bytes":1,"kind":"message"},{"name":"c","bytes":2,"kind":"conn_id"}],
			"messages":{"d":{"value":0,"payload":true},"o":{"value":1,"conn_id":"recv"}},"conn_id":{"initiator_recv":"random","send":"recv"},
			"handshake":{"adopt_on":"o"}}]}}`,
	}
	for name, js := range cases {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

// failOnce fails its first Write.
type failOnce struct {
	net.Conn
	failed bool
	sent   [][]byte
}

func (f *failOnce) Write(b []byte) (int, error) {
	if !f.failed {
		f.failed = true
		return 0, errors.New("ENOBUFS")
	}
	f.sent = append(f.sent, bytes.Clone(b))
	return len(b), nil
}

// TestFailedHandshakeIsResent: a SYN the socket refused is sent again with
// the next write rather than skipped.
func TestFailedHandshakeIsResent(t *testing.T) {
	fc := &failOnce{Conn: dial(t, listen(t).LocalAddr())}
	c, _ := mustBuiltin(t, "utp-bt").WrapConn(fc, Env{Key: testKey})
	if _, err := c.Write(shortHeader(50, 1)); err == nil {
		t.Fatal("first write should fail")
	}
	if _, err := c.Write(shortHeader(50, 2)); err != nil {
		t.Fatal(err)
	}
	if len(fc.sent) != 2 || len(fc.sent[0]) != 20 || fc.sent[0][0] != 0x41 {
		t.Fatalf("retry did not resend the SYN: %d datagrams", len(fc.sent))
	}
}

// TestStaleFragmentsDropped: an incomplete message far behind the newest
// one is discarded, so a later message reusing its ID can't absorb it.
func TestStaleFragmentsDropped(t *testing.T) {
	p := mustBuiltin(t, "gecko-compat")
	r := newReassembler(p.frag, 0xff, capReassemblyClient)
	var out [capWire]byte
	frag := func(id uint64, idx int, b byte) int {
		return r.add(netip.AddrPort{}, &decoded{msgID: id, fragIdx: idx, fragCnt: 2, payload: []byte{b}}, 1, out[:])
	}
	frag(5, 0, 'a') // never completes
	for id := uint64(6); id < 6+20; id++ {
		frag(id&0xff, 0, 'x')
		frag(id&0xff, 1, 'y')
	}
	frag(5, 0, 'b') // the 8-bit wire ID wraps around to 5
	if n := frag(5, 1, 'c'); n != 2 || string(out[:2]) != "bc" {
		t.Fatalf("reassembled %q, want \"bc\" (stale fragment mixed in)", out[:max(n, 0)])
	}
}

// TestMasqueradeRecordsEveryPrelude: with two flow-start preludes, the
// second (sent on a flow that is already served) is recorded too, so
// replaying it from elsewhere is forwarded.
func TestMasqueradeRecordsEveryPrelude(t *testing.T) {
	b, _ := BuiltinJSON("h3-tagged")
	js := strings.Replace(string(b), `"when": "flow_start", "count": 1`, `"when": "flow_start", "count": 2`, 1)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil || !p.Masquerade() {
		t.Fatalf("spec: %v", err)
	}
	target := echoTarget(t, func([]byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	f, _ := p.NewFlow(Env{Key: testKey, Role: RoleClient})
	var batch Batch
	f.Encode(&batch, shortHeader(100, 1), 0)
	legit := dial(t, raw.LocalAddr())
	for _, d := range batch.d {
		legit.Write(d.B)
	}
	time.Sleep(100 * time.Millisecond)
	prober := dial(t, raw.LocalAddr())
	prober.Write(batch.d[1].B) // the second prelude
	prober.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := prober.Read(make([]byte, 16)); err != nil || n != 4 {
		t.Fatalf("replayed second prelude was not forwarded (%v)", err)
	}
}

// TestReorderedFragmentsSurvive: a delayed fragment of an older message
// must not evict a newer partial message.
func TestReorderedFragmentsSurvive(t *testing.T) {
	r := newReassembler(mustBuiltin(t, "gecko-compat").frag, 0xff, capReassemblyClient)
	var out [capWire]byte
	add := func(id uint64, idx int, b byte) int {
		return r.add(netip.AddrPort{}, &decoded{msgID: id, fragIdx: idx, fragCnt: 2, payload: []byte{b}}, 1, out[:])
	}
	for _, base := range []uint64{2, 255} { // ordinary and across the wrap
		next := (base + 1) & 0xff
		add(next, 0, 'n')
		add(base, 0, 'o') // the older message's fragment arrives late
		if n := add(next, 1, 'm'); n != 2 || string(out[:2]) != "nm" {
			t.Fatalf("base %d: newer message lost to a reordered older fragment", base)
		}
		if n := add(base, 1, 'p'); n != 2 || string(out[:2]) != "op" {
			t.Fatalf("base %d: older message did not complete", base)
		}
	}
}

// TestReceiveOnlyPeerStaysServed: a peer that only sends to us stays known
// past PeerIdle, rather than being reclassified (and, under masquerade,
// forwarded).
func TestReceiveOnlyPeerStaysServed(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	target := echoTarget(t, func([]byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{PeerIdle: 300 * time.Millisecond, Masquerade: masqConfig(target.LocalAddr())})
	defer srv.Close()
	served := make(chan struct{}, 64)
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
			served <- struct{}{}
		}
	}()
	cl, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey})
	const n = 10
	for i := 0; i < n; i++ {
		cl.Write(shortHeader(100, byte(i)))
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := len(served); got != n {
		t.Fatalf("served %d of %d datagrams from a receive-only peer", got, n)
	}
	if srv.Stats().MasqFlowOpen.Load() != 0 {
		t.Fatal("an active served flow was forwarded")
	}
}

// TestFailedFirstWriteResendsPreludes: the flow_start preludes go out
// again when the first write fails.
func TestFailedFirstWriteResendsPreludes(t *testing.T) {
	fc := &failOnce{Conn: dial(t, listen(t).LocalAddr())}
	c, _ := mustBuiltin(t, "pre-initial-junk").WrapConn(fc, Env{})
	c.Write(quicInitial(1200))
	if _, err := c.Write(quicInitial(1200)); err != nil {
		t.Fatal(err)
	}
	if len(fc.sent) != 2 || len(fc.sent[0]) > 64 {
		t.Fatalf("retry sent %d datagrams; the junk prelude was not resent", len(fc.sent))
	}
}

// TestFailedFirstWriteRefundsBudget: with a one-prelude budget, a prelude
// the socket refused is still sent on retry.
func TestFailedFirstWriteRefundsBudget(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_prelude_per_flow":1},
		"prelude":[{"when":"flow_start","size":20,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fc := &failOnce{Conn: dial(t, listen(t).LocalAddr())}
	c, _ := p.WrapConn(fc, Env{})
	c.Write(shortHeader(100, 1))
	if _, err := c.Write(shortHeader(100, 2)); err != nil {
		t.Fatal(err)
	}
	if len(fc.sent) != 2 || len(fc.sent[0]) != 20 {
		t.Fatalf("retry sent %d datagrams; the budgeted prelude was not resent", len(fc.sent))
	}
}

// TestStaleEvictionWith64BitIDs: the serial-number half range must not
// overflow for a 64-bit message ID.
func TestStaleEvictionWith64BitIDs(t *testing.T) {
	r := newReassembler(mustBuiltin(t, "gecko-compat").frag, ^uint64(0), capReassemblyClient)
	var out [capWire]byte
	add := func(id uint64, idx int) int {
		return r.add(netip.AddrPort{}, &decoded{msgID: id, fragIdx: idx, fragCnt: 2, payload: []byte{1}}, 1, out[:])
	}
	for id := uint64(0); id < 8; id++ {
		add(id, 0) // fill max_per_peer with messages that never complete
	}
	add(100, 0)
	if n := add(100, 1); n != 2 {
		t.Fatal("stale entries were never evicted with a 64-bit ID, so a new message was dropped")
	}
}

// failAt is a net.Conn whose writes with the given indices fail.
type failAt struct {
	net.Conn
	n    int
	fail map[int]bool
	sent [][]byte
}

func (f *failAt) Write(b []byte) (int, error) {
	i := f.n
	f.n++
	if f.fail[i] {
		return 0, errors.New("ENOBUFS")
	}
	f.sent = append(f.sent, bytes.Clone(b))
	return len(b), nil
}

// TestPartialSendKeepsCounters: when some fragments of a datagram left
// before the socket refused one, the message ID they used stays spent, so
// the next datagram reassembles on its own.
func TestPartialSendKeepsCounters(t *testing.T) {
	p := mustBuiltin(t, "gecko-compat")
	fc := &failAt{Conn: dial(t, listen(t).LocalAddr()), fail: map[int]bool{1: true}}
	c, _ := p.WrapConn(fc, Env{Key: testKey, Seed: seed(4)})
	c.Write(quicInitial(1200)) // fragment 0 leaves, fragment 1 is refused
	next := quicInitial(1252)
	if _, err := c.Write(next); err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: 1}
	_, cc := (&Env{Clock: clk.now}).clock()
	srv, _ := p.newFlow(Env{Key: testKey, Role: RoleServer}, cc, true)
	var got []byte
	for _, d := range fc.sent {
		if payload, _, ok := srv.Decode(bytes.Clone(d), 1); ok {
			got = bytes.Clone(payload)
		}
	}
	if !bytes.Equal(got, next) {
		t.Fatal("the datagram after a partial send did not reassemble: its message ID was reused")
	}
}

// TestRefusedIdlePreludeIsResent: an after_idle prelude the socket refused
// is sent with the retry.
func TestRefusedIdlePreludeIsResent(t *testing.T) {
	p, _ := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":{"after_idle_ms":1000},"content":{"utp_syn":{}}}]}`), CompileOptions{})
	clk := &fakeClock{t: 1e9}
	fc := &failAt{Conn: dial(t, listen(t).LocalAddr()), fail: map[int]bool{1: true}}
	c, _ := p.WrapConn(fc, Env{Clock: clk.now})
	c.Write(shortHeader(50, 1)) // write 0
	clk.advance(2e9)
	c.Write(shortHeader(50, 2)) // the idle prelude, write 1, is refused
	c.Write(shortHeader(50, 3))
	if len(fc.sent) != 3 || len(fc.sent[1]) != 20 {
		t.Fatalf("sent %d datagrams; the refused idle prelude was not resent", len(fc.sent))
	}
}

// failPC is a PacketConn whose first WriteTo fails.
type failPC struct {
	net.PacketConn
	failed bool
	sent   [][]byte
}

func (f *failPC) WriteTo(b []byte, a net.Addr) (int, error) {
	if !f.failed {
		f.failed = true
		return 0, errors.New("ENOBUFS")
	}
	f.sent = append(f.sent, bytes.Clone(b))
	return len(b), nil
}

func TestPacketConnRefusedOpenIsResent(t *testing.T) {
	fp := &failPC{PacketConn: listen(t)}
	srv, _ := mustBuiltin(t, "utp-bt").WrapPacketConn(fp, Env{Key: testKey, Role: RolePeer}, ServerLimits{})
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	if _, err := srv.WriteTo(shortHeader(50, 1), to); err == nil {
		t.Fatal("first write should fail")
	}
	srv.WriteTo(shortHeader(50, 2), to)
	if len(fp.sent) != 2 || len(fp.sent[0]) != 20 || fp.sent[0][0] != 0x41 {
		t.Fatal("the refused SYN was not resent")
	}
}

// TestRollbackKeepsWhatThePeerTaughtUs: if the peer's reply arrived between
// Encode and the failed send, undoing the batch keeps the established state.
func TestRollbackKeepsWhatThePeerTaughtUs(t *testing.T) {
	p := mustBuiltin(t, "utp-bt")
	pr := newPair(t, p)
	// A mimicking peer answers the untagged SYN; a silent server would not.
	peer, _ := p.newFlow(Env{Key: testKey, Seed: seed(7), Role: RolePeer}, pr.c.clk, true)
	var out Batch
	pr.c.Encode(&out, shortHeader(50, 1), pr.clk.now())
	_, reply, _ := peer.Decode(bytes.Clone(out.d[0].B), pr.clk.now()) // SYN → STATE
	if reply == nil {
		t.Fatal("no STATE reply")
	}
	pr.c.Decode(bytes.Clone(reply), pr.clk.now())
	pr.c.unsent()
	if pr.c.peer.flags&pEstablished == 0 {
		t.Fatal("rollback discarded the state the peer's reply established")
	}
}

// TestPacketConnPartialSendKeepsCounters: an opening batch that left in
// part keeps its spent message ID, so the next datagram reassembles.
func TestPacketConnPartialSendKeepsCounters(t *testing.T) {
	p := mustBuiltin(t, "gecko-compat")
	fp := &failNthPC{PacketConn: listen(t), fail: 1}
	srv, _ := p.WrapPacketConn(fp, Env{Key: testKey, Role: RolePeer, Seed: seed(4)}, ServerLimits{})
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	srv.WriteTo(quicInitial(1200), to) // fragment 0 leaves, fragment 1 is refused
	next := quicInitial(1252)
	if _, err := srv.WriteTo(next, to); err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: 1}
	_, cc := (&Env{Clock: clk.now}).clock()
	rx, _ := p.newFlow(Env{Key: testKey, Role: RoleServer}, cc, true)
	var got []byte
	for _, d := range fp.sent {
		if payload, _, ok := rx.Decode(bytes.Clone(d), 1); ok {
			got = bytes.Clone(payload)
		}
	}
	if !bytes.Equal(got, next) {
		t.Fatal("the datagram after a partial send did not reassemble: its message ID was reused")
	}
}

// failNthPC is a PacketConn whose write number fail fails.
type failNthPC struct {
	net.PacketConn
	n, fail int
	sent    [][]byte
}

func (f *failNthPC) WriteTo(b []byte, a net.Addr) (int, error) {
	i := f.n
	f.n++
	if i == f.fail {
		return 0, errors.New("ENOBUFS")
	}
	f.sent = append(f.sent, bytes.Clone(b))
	return len(b), nil
}

func TestTemplateLengthWidth(t *testing.T) {
	js := `{"shaping":1,"key":{"kdf":"hkdf-sha256"},"prelude":[{"when":"flow_start","size":{"uniform":[24,600]},
		"content":{"template":[{"bytes":1,"kind":"length","of":"datagram"},{"bytes":8,"kind":"tag"}]}}]}`
	if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "too narrow") {
		t.Fatalf("a 1-byte length field for 600-byte preludes compiled (%v)", err)
	}
	ok := strings.Replace(js, `"bytes":1,"kind":"length"`, `"bytes":2,"kind":"length"`, 1)
	p, err := CompileJSON([]byte(ok), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := p.NewFlow(Env{Key: testKey, Role: RoleClient})
	var b Batch
	f.Encode(&b, shortHeader(50, 1), 0)
	k, _ := p.deriveKeys(testKey)
	if !p.preludes[0].matchTemplate(b.d[0].B, k) {
		t.Fatal("the server did not recognise a valid template prelude")
	}
}

// TestOnlyOpenersAdmit: a fresh tagged prelude from a non-opening rule
// never opens a flow, and templates that can't be told apart on the wire
// rule out masquerade.
func TestOnlyOpenersAdmit(t *testing.T) {
	b, _ := BuiltinJSON("h3-tagged")
	periodic := func(form int) string {
		return fmt.Sprintf(`{ "when": { "periodic_ms": 1000, "while_active_ms": 60000 }, "count": 1, "content": { "template": [
		{ "name": "qform", "bits": 2, "kind": "const", "value": %d }, { "name": "qrand", "bits": 6, "kind": "random" },
		{ "name": "qts", "bytes": 4, "kind": "timestamp", "unit": "s", "epoch": "unix" }, { "name": "qtag", "bytes": 8, "kind": "tag" } ] } },
    { "when": "flow_start"`, form)
	}
	ambiguous := strings.Replace(string(b), `{ "when": "flow_start"`, periodic(3), 1) // the opener's form
	if p, err := CompileJSON([]byte(ambiguous), CompileOptions{}); err != nil || p.Masquerade() {
		t.Fatalf("an opener indistinguishable from a periodic prelude allowed masquerade (%v)", err)
	}
	js := strings.Replace(string(b), `{ "when": "flow_start"`, periodic(2), 1)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil || !p.Masquerade() {
		t.Fatalf("spec: %v", err)
	}
	target := echoTarget(t, func([]byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{Masquerade: masqConfig(target.LocalAddr())})
	defer srv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	f, _ := p.NewFlow(Env{Key: testKey, Role: RoleClient, Clock: func() int64 { return 0 }, WallStart: time.Now().UnixNano()})
	var batch Batch
	f.Encode(&batch, shortHeader(50, 1), 0)
	batch.Reset()
	f.Tick(&batch, f.NextTimer())
	if batch.Len() != 1 {
		t.Fatalf("periodic tick sent %d", batch.Len())
	}
	prober := dial(t, raw.LocalAddr())
	prober.Write(batch.d[0].B) // fresh, correctly tagged, but not an opener
	prober.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := prober.Read(make([]byte, 16)); err != nil || n != 4 {
		t.Fatalf("a fresh periodic prelude opened a flow (%v)", err)
	}
}

// TestEvictedPeerServedAgain: under masquerade, a served client evicted from
// a full shard is served again on its next authenticated datagram, not
// forwarded.
func TestEvictedPeerServedAgain(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	target := echoTarget(t, func([]byte) []byte { return []byte("site") })
	raw := listen(t)
	srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{MaxPeers: 16, Masquerade: masqConfig(target.LocalAddr())})
	defer srv.Close()
	served := make(chan string, 1024)
	go func() {
		buf := make([]byte, 2048)
		for {
			_, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			served <- from.String()
		}
	}()
	a := dial(t, raw.LocalAddr())
	ca, _ := p.WrapConn(a, Env{Key: testKey})
	ca.Write(shortHeader(50, 1))
	for i := 0; i < 200; i++ { // enough clients that a's shard is all but certain to evict it
		c, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey})
		c.Write(shortHeader(50, 2))
	}
	time.Sleep(200 * time.Millisecond)
	if srv.Stats().Evicted.Load() == 0 {
		t.Fatal("no evictions")
	}
	for len(served) > 0 {
		<-served
	}
	ca.Write(shortHeader(50, 3))
	deadline := time.After(2 * time.Second)
	for {
		select {
		case from := <-served:
			if from == a.LocalAddr().String() {
				if srv.Stats().MasqFlowOpen.Load() != 0 {
					t.Fatal("a served client was forwarded")
				}
				return
			}
		case <-deadline:
			t.Fatal("the evicted client's next datagram was not served")
		}
	}
}

// TestEncodeErrorRestoresState: a write that fails to encode sends nothing,
// so the next write still carries the opener prelude (client) or the
// handshake (server).
func TestEncodeErrorRestoresState(t *testing.T) {
	fc := &failAt{Conn: dial(t, listen(t).LocalAddr()), fail: map[int]bool{}}
	c, _ := mustBuiltin(t, "h3-tagged").WrapConn(fc, Env{Key: testKey})
	if _, err := c.Write(make([]byte, capWire)); err == nil {
		t.Fatal("an oversized write encoded")
	}
	c.Write(shortHeader(50, 1))
	if len(fc.sent) != 2 || len(fc.sent[0]) > 48 {
		t.Fatalf("after an encode error the opener prelude was not sent (%d datagrams)", len(fc.sent))
	}
	fp := &failNthPC{PacketConn: listen(t), fail: -1}
	srv, _ := mustBuiltin(t, "utp-bt").WrapPacketConn(fp, Env{Key: testKey, Role: RolePeer}, ServerLimits{})
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	if _, err := srv.WriteTo(make([]byte, capWire), to); err == nil {
		t.Fatal("an oversized write encoded")
	}
	srv.WriteTo(shortHeader(50, 1), to)
	if len(fp.sent) != 2 || fp.sent[0][0] != 0x41 {
		t.Fatal("after an encode error the SYN was not sent")
	}
}

func TestSCIDRingKeepsRecent(t *testing.T) {
	f := &fwdFlow{}
	pkt := func(id byte) []byte { return []byte{0xc0, 0, 0, 0, 1, 1, 0, 1, id, 0} }
	for id := byte(1); id <= 6; id++ {
		f.recordIssuedCID(pkt(id))
	}
	for id := byte(3); id <= 6; id++ {
		if !f.matchesIssuedCID([]byte{0xc0, 0, 0, 0, 1, 1, id, 0}) {
			t.Fatalf("recent SCID %d forgotten", id)
		}
	}
}

// TestStaleReadmissionIsBounded: a long-stale peer entry does not re-admit
// its address; someone else may hold that tuple by now.
func TestStaleReadmissionIsBounded(t *testing.T) {
	srv, _ := mustBuiltin(t, "h3-tagged").WrapPacketConn(listen(t), Env{Key: testKey}, ServerLimits{PeerIdle: time.Minute})
	s := &srv.shards[0]
	ap := netip.MustParseAddrPort("192.0.2.1:4000")
	ps := &peerState{lastSeen: 1}
	if !srv.servedBefore(s, ap, ps, 1+int64(90*time.Second)) {
		t.Fatal("a peer idle just past PeerIdle was not re-admitted")
	}
	if srv.servedBefore(s, ap, ps, 1+int64(3*time.Minute)) {
		t.Fatal("a long-stale peer entry re-admitted its address")
	}
}

func TestCopilotRound1Rejects(t *testing.T) {
	cases := map[string]string{
		"reply cycle": `{"shaping":1,"framing":{"stages":[{"header":[{"name":"t","bytes":1,"kind":"message"},{"bytes":4,"kind":"random"}],
			"messages":{"d":{"value":0,"payload":true},"st":{"value":2}},"handshake":{"responder":[{"on":"st","reply":"st"}]}}]}}`,
		"48 random nonce bits": `{"shaping":1,"key":{"kdf":"hkdf-sha256"},"framing":{"stages":[{"header":[{"name":"n","bytes":6,"kind":"random"}]},
			{"cipher":"chacha20","nonce":["n"],"nonce_pad":"key"}]}}`,
		"stun over max_wire": `{"shaping":1,"limits":{"max_wire":16},"prelude":[{"when":"flow_start","content":{"stun_binding_request":{}}}]}`,
		"initial over max_wire": `{"shaping":1,"key":{"kdf":"raw"},"limits":{"max_wire":1232},"framing":{"stages":[{"header":[{"name":"s","bytes":8,"kind":"random"}]},
			{"cipher":"blake2b256-xor","salt":"s"}]},"transport":{"quic":{"initial_packet_size":1232}}}`,
	}
	for name, js := range cases {
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	// An opener that would also parse as framed data rules out masquerade.
	b, _ := BuiltinJSON("h3-tagged")
	same := strings.Replace(string(b), `"name": "pform", "bits": 2, "kind": "const", "value": 3`, `"name": "pform", "bits": 2, "kind": "const", "value": 1`, 1)
	if p, err := CompileJSON([]byte(same), CompileOptions{}); err != nil || p.Masquerade() {
		t.Fatalf("an opener indistinguishable from framed data allowed masquerade (%v)", err)
	}
}

func TestMatchNextRespectsMaxWire(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_wire":1232},"prelude":[{"when":"client_hello","size":"match_next","size_fallback":1200,
		"content":{"quic_invalid_initial":{"version":"reserved_random","dcid_len":8,"scid_len":8}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, dgs := newPair(t, p).send(t, quicInitial(1400))
	if len(dgs) != 2 || len(dgs[0].B) != 1200 {
		t.Fatalf("prelude %d bytes, want the 1200-byte fallback under max_wire 1232", len(dgs[0].B))
	}
}

// TestEncodeErrorLeavesNoTrace: the public Flow.Encode undoes itself on
// error, so a retry still sends the opener.
func TestEncodeErrorLeavesNoTrace(t *testing.T) {
	f, _ := mustBuiltin(t, "h3-tagged").NewFlow(Env{Key: testKey, Role: RoleClient})
	var b Batch
	if err := f.Encode(&b, make([]byte, capWire), 0); err == nil || b.Len() != 0 {
		t.Fatalf("oversized encode: err %v, %d datagrams left in the batch", err, b.Len())
	}
	f.Encode(&b, shortHeader(50, 1), 0)
	if b.Len() != 2 {
		t.Fatalf("retry sent %d datagrams; the opener was consumed by the failed encode", b.Len())
	}
}

// TestReceiveKeepsPeriodicAlive: receive traffic alone counts as activity
// for while_active_ms, and rearms the timer.
func TestReceiveKeepsPeriodicAlive(t *testing.T) {
	p, _ := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":{"periodic_ms":1000,"while_active_ms":1500},"content":{"stun_binding_request":{}}}]}`), CompileOptions{})
	raw := listen(t)
	c, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{})
	c.Write(shortHeader(50, 1))
	buf := make([]byte, 2048)
	raw.SetReadDeadline(time.Now().Add(time.Second))
	_, from, _ := raw.ReadFrom(buf)
	go func() {
		for i := 0; i < 40; i++ { // the peer keeps sending; we never write again
			raw.WriteTo([]byte("x"), from)
			time.Sleep(100 * time.Millisecond)
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			if _, err := c.Read(b); err != nil {
				return
			}
		}
	}()
	stun := 0
	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) {
		raw.SetReadDeadline(deadline)
		n, _, err := raw.ReadFrom(buf)
		if err != nil {
			break
		}
		if n == 20 {
			stun++
		}
	}
	c.Close()
	if stun < 2 {
		t.Fatalf("%d periodic preludes while the peer kept sending; receive activity should keep them going", stun)
	}
}

// TestClientChosenIDsDontValidate: a target echoing the client's own DCID
// as a source ID (QUIC error replies do) proves nothing.
func TestClientChosenIDsDontValidate(t *testing.T) {
	f := &fwdFlow{}
	client := []byte{0xc0, 0, 0, 0, 1, 4, 7, 7, 7, 7, 0, 0}
	f.recordClientIDs(client)
	echo := []byte{0xc0, 0, 0, 0, 1, 0, 4, 7, 7, 7, 7, 0}
	f.recordIssuedCID(echo)
	if f.matchesIssuedCID(client) {
		t.Fatal("an echoed client-chosen ID validated the flow")
	}
}

// TestReplayCacheFailsClosed: once an opener on a served flow goes
// unrecorded for lack of room, no new flow is admitted until it expires,
// even after the cache rotates and has room again.
func TestReplayCacheFailsClosed(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	k, _ := p.deriveKeys(testKey)
	base := time.Now().UnixNano()
	c := &codec{p: p, k: k}
	_, c.clk = (&Env{Clock: func() int64 { return 0 }, WallStart: base}).clock()
	// gen makes an opener stamped at server time at, so it is fresh then.
	gen := func(at int64) []byte {
		f, _ := p.NewFlow(Env{Key: testKey, Role: RoleClient, Clock: func() int64 { return 0 }, WallStart: base + at})
		var b Batch
		f.Encode(&b, shortHeader(50, 1), 0)
		return bytes.Clone(b.d[0].B)
	}
	tmpl := p.preludes[0].tmpl
	window := int64(time.Minute)
	gen1 := 2*window + 2e9 // one cache generation
	run := func(fill bool) bool {
		r := newReplayCaches(window, 1)
		r.admit(c, gen(1), tmpl, 1) // fills the one slot
		if fill {
			r.record(c, gen(gen1-1e9), tmpl, gen1-1e9) // no room: unrecorded
		}
		at := gen1 + 1e9 // rotated: the cache has room again
		return r.admit(c, gen(at), tmpl, at)
	}
	if !run(false) {
		t.Fatal("control: a fresh opener after rotation was refused")
	}
	if run(true) {
		t.Fatal("admitted a new flow while an unrecorded opener could still be replayed")
	}
}

// TestClientIDOverflowFailsClosed: flooding the relay with client IDs
// can't evict the one the target will echo.
func TestClientIDOverflowFailsClosed(t *testing.T) {
	f := &fwdFlow{}
	pkt := func(id byte) []byte { return []byte{0xc0, 0, 0, 0, 1, 1, id, 0, 0} }
	f.recordClientIDs(pkt(7))
	for id := byte(100); id < 120; id++ {
		f.recordClientIDs(pkt(id))
	}
	f.recordIssuedCID([]byte{0xc0, 0, 0, 0, 1, 0, 1, 7, 0}) // target echoes ID 7
	if f.matchesIssuedCID(pkt(7)) {
		t.Fatal("an evicted client-chosen ID was echoed back and validated the flow")
	}
}

// TestOpenerGoesFirst: a tagged non-opener rule listed before the opener
// still goes out after it, and masquerade needs budget for the opener.
func TestOpenerGoesFirst(t *testing.T) {
	b, _ := BuiltinJSON("h3-tagged")
	hello := `{ "when": "client_hello", "count": 1, "size": 30, "content": { "template": [
		{ "name": "hform", "bits": 2, "kind": "const", "value": 2 }, { "name": "hrand", "bits": 6, "kind": "random" },
		{ "name": "hts", "bytes": 4, "kind": "timestamp", "unit": "s", "epoch": "unix" }, { "name": "htag", "bytes": 8, "kind": "tag" } ] } },
    { "when": "flow_start"`
	js := strings.Replace(string(b), `{ "when": "flow_start"`, hello, 1)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil || !p.Masquerade() {
		t.Fatalf("spec: %v", err)
	}
	_, dgs := newPair(t, p).send(t, quicInitial(1200))
	if len(dgs) < 3 || dgs[0].B[0]>>6 != 3 {
		t.Fatalf("first datagram %x is not the opener", dgs[0].B[:1])
	}
	noBudget := strings.Replace(string(b), `"outer": "quic",`, `"outer": "quic", "limits": { "max_prelude_per_flow": 0 },`, 1)
	if p, err := CompileJSON([]byte(noBudget), CompileOptions{}); err != nil || p.Masquerade() {
		t.Fatalf("masquerade allowed with no budget for the opener (%v)", err)
	}
}

func TestDefaultInitialRespectsMaxWire(t *testing.T) {
	b, _ := BuiltinJSON("utp-bt")
	js := strings.Replace(string(b), `"outer": "utp",`, `"outer": "utp", "limits": { "max_wire": 1225 },`, 1)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Transport(false).InitialPacketSize; int(got)+p.MaxOverhead() > 1225 {
		t.Fatalf("default Initial %d plus overhead exceeds max_wire 1225", got)
	}
	tooSmall := strings.Replace(string(b), `"outer": "utp",`, `"outer": "utp", "limits": { "max_wire": 1210 },`, 1)
	if _, err := CompileJSON([]byte(tooSmall), CompileOptions{}); err == nil {
		t.Fatal("a wire cap too small for a 1200-byte Initial compiled")
	}
}

func TestTightWireDisablesPMTUD(t *testing.T) {
	b, _ := BuiltinJSON("utp-bt")
	js := strings.Replace(string(b), `"outer": "utp",`, `"outer": "utp", "limits": { "max_wire": 1232 },`, 1)
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Transport(true).DisablePathMTUDiscovery {
		t.Fatal("PMTUD enabled although probes can't fit the 1232-byte wire cap")
	}
	if mustBuiltin(t, "utp-bt").Transport(true).DisablePathMTUDiscovery {
		t.Fatal("PMTUD disabled for the default wire cap with Don't Fragment")
	}
}

func TestGapWaitHonorsDeadlineAndClose(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":"flow_start","count":1,"gap_ms":200,"size":8,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.WrapConn(dial(t, listen(t).LocalAddr()), Env{})
	if err != nil {
		t.Fatal(err)
	}
	c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	start := time.Now()
	if _, err := c.Write(shortHeader(50, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write past its deadline returned %v", err)
	}
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("the gap wait ignored the 20 ms deadline (%v)", el)
	}
	c2, err := p.WrapConn(dial(t, listen(t).LocalAddr()), Env{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(20 * time.Millisecond); c2.Close() }()
	start = time.Now()
	if _, err := c2.Write(shortHeader(50, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write interrupted by Close returned %v", err)
	}
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("Close didn't interrupt the gap wait (%v)", el)
	}
	// A deadline moved earlier during the wait takes effect at once.
	c3, err := p.WrapConn(dial(t, listen(t).LocalAddr()), Env{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(20 * time.Millisecond); c3.SetWriteDeadline(time.Now()) }()
	start = time.Now()
	if _, err := c3.Write(shortHeader(50, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write aborted by a new deadline returned %v", err)
	}
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("a deadline set during the wait was ignored (%v)", el)
	}
}

func TestNormalClampsBeforeConverting(t *testing.T) {
	for _, max := range []int64{8, math.MaxInt64} {
		d, err := compileDist(&Dist{Normal: &NormalSpec{Mean: 1e20, SD: 0, Min: 2, Max: max}}, "x", 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if v := d.sample(newPRNG([32]byte{}), 0); v != max {
			t.Fatalf("huge mean sampled %d, want the max %d", v, max)
		}
	}
}

func TestMasqueradeRejectsNegativeLimits(t *testing.T) {
	for _, mut := range []func(*MasqueradeConfig){
		func(c *MasqueradeConfig) { c.MaxReplayEntries = -1 },
		func(c *MasqueradeConfig) { c.Bandwidth = -1 },
		func(c *MasqueradeConfig) { c.Bandwidth = 1000 },
		func(c *MasqueradeConfig) { c.Burst = -1 },
		func(c *MasqueradeConfig) { c.NewFlowsPerSource = -1 },
		func(c *MasqueradeConfig) { c.Idle = -time.Second },
		func(c *MasqueradeConfig) { c.Lifetime = -time.Second },
	} {
		cfg := &MasqueradeConfig{Server: "x:443"}
		mut(cfg)
		if _, err := cfg.withDefaults(); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

func TestLongHeaderNoteCoversRandomContent(t *testing.T) {
	big, err := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":"flow_start","size":1250,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(big.Notes()) == 0 {
		t.Fatal("1250-byte random preludes can set the long-header bit, but no note")
	}
	cleared, err := CompileJSON([]byte(`{"shaping":1,"prelude":[{"when":"flow_start","size":1250,"content":{"random":{}},"set":[{"byte":0,"and":127}]}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared.Notes()) != 0 {
		t.Fatalf("an edit clearing the bit still noted: %v", cleared.Notes())
	}
	small, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_wire":1000},"prelude":[{"when":"client_hello","size":"match_next","size_fallback":900,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(small.Notes()) != 0 {
		t.Fatalf("match_next under a 1000-byte wire cap can't reach 1200 bytes, yet noted: %v", small.Notes())
	}
}

func TestUnframedHintsIgnoreWireCap(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_wire":1000},"prelude":[{"when":"flow_start","size":8,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := p.QUICHints(true)
	if h.InitialPacketSize < 1200 || h.DisablePathMTUDiscovery {
		t.Fatalf("an unframed spec's QUIC hints followed the prelude-only wire cap: %+v", h)
	}
}

func TestUnframedInitialOverrideIgnoresWireCap(t *testing.T) {
	_, err := CompileJSON([]byte(`{"shaping":1,"limits":{"max_wire":1000},"transport":{"quic":{"initial_packet_size":1200}},
		"prelude":[{"when":"flow_start","size":8,"content":{"random":{}}}]}`), CompileOptions{})
	if err != nil {
		t.Fatalf("an unframed spec's initial_packet_size was held to the prelude-only wire cap: %v", err)
	}
}

// TestLargeReplyNotStarved: once small replies hold the byte budget in
// steady debt, a large reply still passes whenever the debt clears.
func TestLargeReplyNotStarved(t *testing.T) {
	var bucket tokenBucket
	const rate = 1 << 14
	now := int64(1)
	for i := 0; i < 200; i++ { // oversubscribe: 1200 B every 50 ms is 24 KB/s
		bucket.spend(1200, rate, now)
		now += int64(50 * time.Millisecond)
	}
	if bucket.tokens >= 1200 {
		t.Fatalf("setup: the bucket isn't in steady debt (%v tokens)", bucket.tokens)
	}
	passed := false
	for i := 0; i < 40 && !passed; i++ {
		bucket.spend(1200, rate, now)
		now += int64(50 * time.Millisecond)
		bucket.refill(rate, rate, now) // so the spend below charges without refilling
		before := bucket.tokens
		passed = bucket.spend(2000, rate, now)
		if passed && bucket.tokens != before-2000 {
			t.Fatal("a large datagram passed without being charged in full")
		}
		now += int64(50 * time.Millisecond)
	}
	if !passed {
		t.Fatal("a large reply starved behind small ones")
	}
	// Oversubscribed for 10 s, the admitted bytes stay within the budget.
	var over tokenBucket
	admitted := 0.0
	for t0 := int64(1); t0 < int64(10*time.Second); t0 += int64(20 * time.Millisecond) {
		if over.spend(capWire, rate, t0) {
			admitted += capWire
		}
	}
	if admitted > rate*10+rate+capWire {
		t.Fatalf("admitted %v bytes in 10 s under a %v B/s budget", admitted, float64(rate))
	}
	var b2 tokenBucket
	sent := 0.0
	for now := int64(1); now < int64(10*time.Second); now += int64(10 * time.Millisecond) {
		if b2.spend(1500, rate, now) {
			sent += 1500
		}
	}
	if sent > rate*10+rate+1500 {
		t.Fatalf("sent %v bytes in 10 s at %v B/s", sent, float64(rate))
	}
}

func TestBucketClock(t *testing.T) {
	var b tokenBucket
	b.spend(100, 1000, 0) // a clock that starts at 0
	b.spend(950, 1000, 0) // in debt now
	if b.spend(1, 1000, int64(10*time.Millisecond)) {
		t.Fatal("debt was wiped because the clock started at 0")
	}
	var c tokenBucket
	c.spend(10, 1000, int64(time.Second))
	before := c.tokens
	c.take(0, 1000, 1000, 0) // the clock steps back
	if c.tokens < before {
		t.Fatal("a backwards clock step removed tokens")
	}
	// Out-of-order stamps (callers read the clock before the lock) must
	// not credit the same interval twice.
	var e tokenBucket
	e.spend(1000, 1000, int64(time.Second)) // empties it
	e.spend(0, 1000, int64(1100*time.Millisecond))
	e.spend(0, 1000, int64(1000*time.Millisecond)) // an older stamp
	e.refill(1000, 1000, int64(1100*time.Millisecond))
	if e.tokens > 100+1 {
		t.Fatalf("out-of-order stamps over-credited the bucket: %v tokens after 100 ms at 1000/s", e.tokens)
	}
	var d tokenBucket
	d.spend(2000, 1000, -int64(10*time.Second)) // a clock that starts negative
	if !d.spend(1, 1000, -int64(8*time.Second)) {
		t.Fatal("a bucket started at a negative time never refilled")
	}
}

// TestMasqueradeDropsOversizeReplies: a target reply over the wire cap is
// dropped and counted, and the flow survives to relay the next reply.
func TestMasqueradeDropsOversizeReplies(t *testing.T) {
	p := mustBuiltin(t, "h3-tagged")
	n := 0
	target := echoTarget(t, func(d []byte) []byte {
		n++
		if n == 1 {
			return bytes.Repeat([]byte{1}, 3000)
		}
		return []byte("site")
	})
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
	probe := dial(t, raw.LocalAddr())
	probe.Write(bytes.Repeat([]byte{9}, 1500)) // budget for the relayed replies
	time.Sleep(100 * time.Millisecond)
	probe.Write([]byte("again"))
	probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	k, err := probe.Read(buf)
	if err != nil || string(buf[:k]) != "site" {
		t.Fatalf("after an oversized reply the flow didn't relay the next one (%q, %v)", buf[:k], err)
	}
	if srv.Stats().MasqOversizeDrop.Load() != 1 {
		t.Fatalf("oversize drops %d, want 1", srv.Stats().MasqOversizeDrop.Load())
	}
}

// errOnce is a PacketConn whose first read fails with err.
type errOnce struct {
	net.PacketConn
	err  error
	done bool
}

func (e *errOnce) ReadFrom(b []byte) (int, net.Addr, error) {
	if !e.done {
		e.done = true
		return 0, nil, e.err
	}
	return e.PacketConn.ReadFrom(b)
}

// errOnceConn is a connected UDP Conn whose first read fails with err. It
// exposes the socket through Upstream, as sing-box wrappers do.
type errOnceConn struct {
	*net.UDPConn
	err  error
	done bool
}

func (e *errOnceConn) Read(b []byte) (int, error) {
	if !e.done {
		e.done = true
		return 0, e.err
	}
	return e.UDPConn.Read(b)
}

func (e *errOnceConn) Upstream() any { return e.UDPConn }

// TestReadErrorsDontEndTheLoop exercises the platform-specific read paths
// by standing in for their errors: an oversized datagram (WSAEMSGSIZE on
// Windows) on the server and client, and a spoofable ECONNREFUSED on the
// client's connected socket, are skipped and the next datagram delivered.
func TestReadErrorsDontEndTheLoop(t *testing.T) {
	oversize := errors.New("WSAEMSGSIZE")
	old := isOversize
	isOversize = func(err error) bool { return errors.Is(err, oversize) }
	defer func() { isOversize = old }()
	for _, name := range []string{"salamander-compat", "pre-initial-junk"} { // framed and passthrough
		p := mustBuiltin(t, name)
		raw := listen(t)
		srv, _ := p.WrapPacketConn(&errOnce{PacketConn: raw, err: oversize}, Env{Key: testKey}, ServerLimits{})
		cli, _ := p.WrapConn(dial(t, raw.LocalAddr()), Env{Key: testKey})
		pkt := shortHeader(100, 1)
		cli.Write(pkt)
		srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := srv.ReadFrom(buf)
		if name == "pre-initial-junk" {
			if !errors.Is(err, oversize) { // passthrough returns what the socket returns
				t.Fatalf("passthrough hid the socket's own error: %v", err)
			}
			continue
		}
		for err == nil && !bytes.Equal(buf[:n], pkt) {
			n, _, err = srv.ReadFrom(buf)
		}
		if err != nil {
			t.Fatalf("an oversized datagram ended the server's read loop: %v", err)
		}
	}
	p := mustBuiltin(t, "salamander-compat")
	for _, injected := range []error{oversize, syscall.ECONNREFUSED} {
		raw := listen(t)
		srv, _ := p.WrapPacketConn(raw, Env{Key: testKey}, ServerLimits{})
		cli, err := p.WrapConn(&errOnceConn{UDPConn: dial(t, raw.LocalAddr()), err: injected}, Env{Key: testKey})
		if err != nil {
			t.Fatal(err)
		}
		cli.Write(shortHeader(10, 1))
		buf := make([]byte, 2048)
		srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, from, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		pkt := shortHeader(200, 2)
		srv.WriteTo(pkt, from)
		cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := cli.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("%v ended the client's read: %v", injected, err)
		}
	}
}

// TestReplyLimiterClock: a clock pinned at 0 still rate-limits replies.
func TestReplyLimiterClock(t *testing.T) {
	var r replyLimiter
	seed := maphash.MakeSeed()
	a := netip.MustParseAddr("192.0.2.7")
	allowed := 0
	for i := 0; i < 50; i++ {
		if r.allow(seed, a, 0) {
			allowed++
		}
	}
	if allowed > replyRatePerSec {
		t.Fatalf("%d replies allowed at a pinned clock; the limit is %d", allowed, replyRatePerSec)
	}
}
