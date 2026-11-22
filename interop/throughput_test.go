package interop

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/getlantern/warren/transport/hy2"
)

func sink(conn net.Conn, _ string) {
	var want int64
	if binary.Read(conn, binary.BigEndian, &want) != nil {
		return
	}
	n, _ := io.CopyN(io.Discard, conn, want)
	binary.Write(conn, binary.BigEndian, n)
}

// TestThroughput is the §13 table: 32 MiB of hysteria2 over loopback per
// mode. Loopback is CPU-bound, so this measures per-packet cost.
func TestThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("throughput run")
	}
	modes := []struct {
		name string
		o    hy2.Options
	}{
		{"plain", hy2.Options{Obfs: hy2.ObfsNone}},
		{"utpshape", hy2.Options{Obfs: hy2.ObfsUTP, ObfsKey: secret}},
		{"salamander (sing-quic)", hy2.Options{Obfs: hy2.ObfsSalamander, ObfsKey: secret}},
	}
	for _, n := range []string{"utp-bt", "salamander-compat", "gecko-compat", "webrtc-dtls", "h3-tagged"} {
		p, _ := glamour.Builtin(n)
		modes = append(modes, struct {
			name string
			o    hy2.Options
		}{"glamour " + n, hy2.Options{Shaper: &glamour.Shaper{Program: p}, ObfsKey: secret}})
	}
	const total = 32 << 20
	chunk := make([]byte, 32<<10)
	report := "\n"
	for _, m := range modes {
		sc, cc := udp(t), udp(t)
		o := m.o
		o.Password = "pw"
		srv, err := hy2.Serve(context.Background(), sc, key("server"), o, sink)
		if err != nil {
			t.Fatal(err)
		}
		pub := [32]byte(key("server").Public().(ed25519.PublicKey))
		cl, err := hy2.Dial(context.Background(), cc, sc.LocalAddr().(*net.UDPAddr).AddrPort(), pub, o)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		conn, err := cl.DialConn(ctx, "sink:1")
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		binary.Write(conn, binary.BigEndian, int64(total))
		for sent := 0; sent < total; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		var got int64
		binary.Read(conn, binary.BigEndian, &got)
		el := time.Since(start)
		report += fmt.Sprintf("%-32s %7.1f MB/s\n", m.name, float64(got)/el.Seconds()/1e6)
		conn.Close()
		cancel()
		cl.Close()
		srv.Close()
	}
	t.Log(report)
}
