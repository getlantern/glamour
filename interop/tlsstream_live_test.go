//go:build live

package interop

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	utls "github.com/metacubex/utls"
	"golang.org/x/net/http2"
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
	defer raw.Close()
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
	req, _ := http.NewRequest(http.MethodHead, "https://"+host+"/", nil)
	var resp *http.Response
	if alpn == "h2" {
		// A Chrome hello offers h2, which real servers pick.
		cc, err := (&http2.Transport{}).NewClientConn(tc)
		if err != nil {
			return err
		}
		resp, err = cc.RoundTrip(req)
		if err != nil {
			return err
		}
	} else {
		if err := req.Write(tc); err != nil {
			return err
		}
		if resp, err = http.ReadResponse(bufio.NewReader(tc), req); err != nil {
			return err
		}
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("status %s", resp.Status)
	}
	return nil
}
