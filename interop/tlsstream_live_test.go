//go:build live

package interop

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	utls "github.com/metacubex/utls"
)

// TestTLSStreamLive completes verified handshakes and a request with real
// HTTPS servers, GLAMOUR_TLS_HOSTS (comma-separated) or a default few,
// through every tls.client_hello cut, with crypto/tls and a uTLS Chrome
// hello. In-country, set GLAMOUR_TLS_HOSTS to names the censor blocks by
// SNI, and compare with no cut.
func TestTLSStreamLive(t *testing.T) {
	hosts := strings.Split(os.Getenv("GLAMOUR_TLS_HOSTS"), ",")
	if hosts[0] == "" {
		hosts = []string{"www.wikipedia.org", "www.cloudflare.com", "example.com"}
	}
	specs := map[string]string{"no cut": ""}
	for k, v := range tlsStreamSpecs {
		specs[k] = v
	}
	for _, host := range hosts {
		for what, steps := range specs {
			for _, stack := range []string{"crypto/tls", "utls chrome"} {
				err := liveTLS(t, host, steps, stack)
				t.Logf("%-22s %-30s %-12s %v", host, what, stack, err)
				if err != nil && what != "no cut" {
					t.Errorf("%s, %s, %s: %v", host, what, stack, err)
				}
			}
		}
	}
}

func liveTLS(t *testing.T, host, steps, stack string) error {
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, "443"), 5*time.Second)
	if err != nil {
		return err
	}
	var c net.Conn = raw
	if steps != "" {
		if c, err = streamProgram(t, steps).WrapStream(raw, glamour.Env{}); err != nil {
			return err
		}
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var tc net.Conn
	var alpn string
	if stack == "crypto/tls" {
		t := tls.Client(c, &tls.Config{ServerName: host})
		if err := t.Handshake(); err != nil {
			return err
		}
		tc, alpn = t, t.ConnectionState().NegotiatedProtocol
	} else {
		u := utls.UClient(c, &utls.Config{ServerName: host}, utls.HelloChrome_Auto)
		if err := u.Handshake(); err != nil {
			return err
		}
		tc, alpn = u, u.ConnectionState().NegotiatedProtocol
	}
	defer tc.Close()
	if alpn == "h2" {
		// A Chrome hello offers h2: the server's first frame is SETTINGS.
		if _, err := io.WriteString(tc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"); err != nil {
			return err
		}
		hdr := make([]byte, 9)
		if _, err := io.ReadFull(tc, hdr); err != nil {
			return err
		}
		if hdr[3] != 4 {
			return fmt.Errorf("an h2 frame of type %d first, not SETTINGS", hdr[3])
		}
		return nil
	}
	if _, err := io.WriteString(tc, "HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(tc, buf); err != nil {
		return err
	}
	if !strings.HasPrefix(string(buf), "HTTP/1.1") {
		return io.ErrUnexpectedEOF
	}
	return nil
}
