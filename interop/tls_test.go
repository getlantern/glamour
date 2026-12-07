package interop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/sagernet/quic-go"
)

// sniRecorder keeps the first datagram quic-go sends.
type sniRecorder struct {
	net.PacketConn
	mu    sync.Mutex
	first []byte
}

func (r *sniRecorder) WriteTo(b []byte, a net.Addr) (int, error) {
	r.mu.Lock()
	if r.first == nil {
		r.first = append([]byte(nil), b...)
	}
	r.mu.Unlock()
	return r.PacketConn.WriteTo(b, a)
}

// TestTLSSNITransforms dials a stock quic-go server with the SNI transformed
// as transport.tls.sni asks, verifying the server by a pinned certificate as
// RequirePin demands. The server ignores the name it receives, so both
// transforms are client_only; the first Initial never carries the real name,
// and a wrong pin fails the handshake.
func TestTLSSNITransforms(t *testing.T) {
	cert := selfSigned(t)
	srv, err := quic.Listen(udp(t), &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"glamour"}},
		&quic.Config{Versions: []quic.Version{quic.Version1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		for {
			conn, err := srv.Accept(context.Background())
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
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	const real = "blocked.example.com"
	// With quic-go's own SNI cutting off, the name sits whole in one CRYPTO
	// frame when it is sent, which the control dial confirms.
	t.Setenv("QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING", "true")
	if sent, err := dialSNI(t, srv.Addr(), real, pin, real); err != nil || !sent {
		t.Fatalf("control: sent %v, %v", sent, err)
	}
	for _, mode := range []string{"none", "punycode_hex", "punycode_keyword"} {
		p, err := glamour.CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"`+mode+`"}}}`), glamour.CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tr := p.Transport(false)
		if !tr.RequirePin() {
			t.Fatalf("%s: RequirePin is false", mode)
		}
		for _, wrongPin := range []bool{false, true} {
			want := pin
			if wrongPin {
				want[0] ^= 1
			}
			sent, err := dialSNI(t, srv.Addr(), tr.ServerName(real), want, real)
			if sent {
				t.Fatalf("%s: the first Initial carries %q", mode, real)
			}
			if wrongPin != (err != nil) {
				t.Fatalf("%s, wrong pin %v: %v", mode, wrongPin, err)
			}
		}
	}
}

// dialSNI dials srv with serverName in the ClientHello and the server's
// certificate pinned, runs an echo, and reports whether the first Initial
// carried real whole in a CRYPTO frame.
func dialSNI(t *testing.T, srv net.Addr, serverName string, pin [32]byte, real string) (sent bool, _ error) {
	t.Helper()
	pc := &sniRecorder{PacketConn: udp(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conf := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // replaced by the pin check below
		NextProtos:         []string{"glamour"},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if sha256.Sum256(c.RawSubjectPublicKeyInfo) != pin {
				return errors.New("certificate doesn't match the pin")
			}
			return nil
		},
	}
	conn, err := quic.Dial(ctx, pc, srv, conf, &quic.Config{Versions: []quic.Version{quic.Version1}})
	pc.mu.Lock()
	first := pc.first
	pc.mu.Unlock()
	if first == nil {
		t.Fatal("no Initial sent")
	}
	for _, f := range cryptoFrames(t, quic.Version1, first) {
		sent = sent || bytes.Contains(f, []byte(real))
	}
	if err != nil {
		return sent, err
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return sent, err
	}
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return sent, err
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		return sent, err
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(st, got); err != nil {
		return sent, err
	}
	if string(got) != "ping" {
		t.Fatal("echo corrupted")
	}
	return sent, nil
}
