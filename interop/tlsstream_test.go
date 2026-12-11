package interop

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	utls "github.com/metacubex/utls"
)

// tlsStreamSpecs cut the ClientHello as CircumVolve's TLS program does
// (before the extensions) and inside the SNI, by records and by writes.
var tlsStreamSpecs = map[string]string{
	"records before the extensions": `{"split":{"field":"records","pieces":2,"at":["tls.extensions.start"]}}`,
	"records inside the SNI":        `{"split":{"field":"records","pieces":4,"at":["tls.sni.middle"]}}`,
	"writes inside the SNI":         `{"segment":{"pieces":3,"at":["tls.sni.middle"],"delay_ms":5}}`,
	"both":                          `{"split":{"field":"records","pieces":3,"at":["tls.sni.start"]}},{"segment":{"pieces":{"uniform":[2,6]},"at":["tls.sni.middle"],"delay_ms":{"uniform":[0,10]}}}`,
}

func streamProgram(t *testing.T, steps string) *glamour.Program {
	t.Helper()
	p, err := glamour.CompileJSON([]byte(`{"shaping":1,"rules":[{"on":{"unit":"tls.client_hello","dir":"out"},"do":[`+steps+`]}]}`), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// writeLog keeps each write.
type writeLog struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, append([]byte(nil), b...))
	w.mu.Unlock()
	return w.Conn.Write(b)
}

// helloRecords is the ClientHello's records and the writes that carry them.
func helloRecords(t *testing.T, writes [][]byte) (recs [][]byte, carried [][]byte) {
	t.Helper()
	var flight []byte
	for _, w := range writes {
		flight = append(flight, w...)
		carried = append(carried, w)
		recs = recs[:0]
		var msg []byte
		for b := flight; len(b) >= 5 && len(b) >= 5+int(binary.BigEndian.Uint16(b[3:])); {
			n := int(binary.BigEndian.Uint16(b[3:]))
			recs = append(recs, b[5:5+n])
			msg = append(msg, b[5:5+n]...)
			b = b[5+n:]
			if len(msg) >= 4 && len(msg) >= 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
				return recs, carried
			}
		}
	}
	t.Fatal("no whole ClientHello")
	return nil, nil
}

// A uTLS Chrome ClientHello, as sing-box and samizdat build it, completes a
// handshake with crypto/tls through every cut, and no record or write the
// SNI is cut in holds the whole name.
func TestTLSStreamUTLSChrome(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.StartTLS()
	defer srv.Close()
	const name = "shaping.glamour.example"
	for what, steps := range tlsStreamSpecs {
		t.Run(what, func(t *testing.T) {
			p := streamProgram(t, steps)
			raw, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			log := &writeLog{Conn: raw}
			wc, err := p.WrapStream(log, glamour.Env{})
			if err != nil {
				t.Fatal(err)
			}
			c := utls.UClient(wc, &utls.Config{ServerName: name, InsecureSkipVerify: true}, utls.HelloChrome_Auto)
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if err := c.Handshake(); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			if body, _ := io.ReadAll(c); !bytes.HasSuffix(body, []byte("ok")) {
				t.Fatalf("response %q", body)
			}
			log.mu.Lock()
			recs, writes := helloRecords(t, log.writes)
			log.mu.Unlock()
			if len(recs) < 2 && len(writes) < 2 {
				t.Fatalf("the ClientHello went out whole: %d records, %d writes", len(recs), len(writes))
			}
			whole := func(parts [][]byte) bool {
				for _, x := range parts {
					if bytes.Contains(x, []byte(name)) {
						return true
					}
				}
				return false
			}
			if what == "records inside the SNI" && whole(recs) || what != "records inside the SNI" && what != "records before the extensions" && whole(writes) {
				t.Errorf("the whole SNI is in one piece")
			}
		})
	}
}

// crypto/tls's own ClientHello does too.
func TestTLSStreamCryptoTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.StartTLS()
	defer srv.Close()
	for what, steps := range tlsStreamSpecs {
		p := streamProgram(t, steps)
		raw, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		wc, _ := p.WrapStream(raw, glamour.Env{})
		c := tls.Client(wc, &tls.Config{ServerName: "example.com", RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := c.Handshake(); err != nil {
			t.Errorf("%s: %v", what, err)
		} else {
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			if body, _ := io.ReadAll(c); !bytes.HasSuffix(body, []byte("ok")) {
				t.Errorf("%s: response %q", what, body)
			}
		}
		c.Close()
	}
}
