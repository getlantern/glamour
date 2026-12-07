package glamour

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTransport(t *testing.T) {
	js := `{"shaping":1,"transport":{
		"quic":{"initial_packet_size":1220,"disable_path_mtu_discovery":true,"idle_timeout_ms":30000,
		        "keep_alive_period_ms":10000,"stream_receive_window":1048576,"connection_receive_window":2621440,
		        "max_concurrent_streams":64},
		"up_mbps":20,"down_mbps":100,"bbr_profile":"conservative",
		"hop_interval_ms":30000,"hop_interval_max_ms":60000,"chrome_parrot":false,
		"server":{"ignore_client_bandwidth":true,"udp_timeout_ms":60000}}}`
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(true)
	want := Transport{
		InitialPacketSize: 1220, DisablePathMTUDiscovery: true,
		IdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second,
		StreamReceiveWindow: 1 << 20, ConnectionReceiveWindow: 5 << 19, MaxConcurrentStreams: 64,
		SendBPS: 20 * bytesPerMbps, ReceiveBPS: 100 * bytesPerMbps, SendSet: true, ReceiveSet: true,
		BBRProfile: "conservative", HopInterval: 30 * time.Second, HopIntervalMax: time.Minute,
		UDPTimeout: time.Minute,
	}
	if tr.ChromeParrot != OptOff || tr.IgnoreClientBandwidth != OptOn {
		t.Fatalf("tri-state bools wrong: %+v", tr)
	}
	tr.ChromeParrot, tr.IgnoreClientBandwidth = OptUnset, OptUnset
	if !reflect.DeepEqual(tr, want) {
		t.Fatalf("got  %+v\nwant %+v", tr, want)
	}
}

// TestTransportDefaults: a spec without transport fills only what the
// overhead dictates, and never enables PMTUD without Don't Fragment.
func TestTransportDefaults(t *testing.T) {
	p := mustBuiltin(t, "utp-bt")
	tr := p.Transport(false)
	if tr.InitialPacketSize != 1212 || !tr.DisablePathMTUDiscovery || tr.SendSet || tr.ReceiveSet || tr.IdleTimeout != 0 {
		t.Fatalf("defaults %+v", tr)
	}
	js := `{"shaping":1,"transport":{"quic":{"disable_path_mtu_discovery":false}}}`
	q, _ := CompileJSON([]byte(js), CompileOptions{})
	if !q.Transport(false).DisablePathMTUDiscovery || q.Transport(true).DisablePathMTUDiscovery {
		t.Fatal("PMTUD must follow Don't Fragment")
	}
}

func TestTransportRejects(t *testing.T) {
	cases := map[string]string{
		"packet too small":     `{"quic":{"initial_packet_size":1100}}`,
		"packet over overhead": `{"quic":{"initial_packet_size":1452}}`,
		"window too big":       `{"quic":{"stream_receive_window":67108864}}`,
		"stream over conn":     `{"quic":{"stream_receive_window":2097152,"connection_receive_window":1048576}}`,
		"keepalive too fast":   `{"quic":{"keep_alive_period_ms":100}}`,
		"keepalive past idle":  `{"quic":{"idle_timeout_ms":10000,"keep_alive_period_ms":10000}}`,
		"mbps too high":        `{"up_mbps":100000}`,
		"bad bbr":              `{"bbr_profile":"turbo"}`,
		"hop too fast":         `{"hop_interval_ms":100}`,
		"hop max below min":    `{"hop_interval_ms":30000,"hop_interval_max_ms":10000}`,
		"hop max alone":        `{"hop_interval_max_ms":10000}`,
		"unknown knob":         `{"quic":{"congestion":"cubic"}}`,
	}
	for name, tr := range cases {
		// A 20-byte framing so the overhead-dependent size bound applies.
		js := `{"shaping":1,"key":{"kdf":"hkdf-sha256"},"framing":{"stages":[{"header":[{"name":"n","bytes":8,"kind":"counter"},{"bytes":4,"kind":"random"},{"bytes":8,"kind":"random"}]},{"cipher":"aes-256-ctr","iv":{"header_bytes":[0,8],"block_counter":4}}]},"transport":` + tr + `}`
		if _, err := CompileJSON([]byte(js), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	// Over 1232 with the overhead compiles, with a warning.
	js := `{"shaping":1,"transport":{"quic":{"initial_packet_size":1350}}}`
	p, err := CompileJSON([]byte(js), CompileOptions{})
	if err != nil || len(p.Warnings()) == 0 || !strings.Contains(p.Warnings()[0], "1232") {
		t.Fatalf("want a 1232-byte warning: %v %v", err, p.Warnings())
	}
}

// TestTransportInHash: transport knobs are part of the arm identity.
func TestTransportInHash(t *testing.T) {
	a, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"up_mbps":10}}`), CompileOptions{})
	b, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"up_mbps":20}}`), CompileOptions{})
	if a.Hash() == b.Hash() {
		t.Fatal("different transport knobs share a hash")
	}
}

func TestQUICVersionsAndClientPorts(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"transport":{"quic":{"versions":["v2","v1"]},"client_ports":[1024,20000]}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(false)
	if tr.QUICVersions != [2]uint32{quicVersion2, quicVersion1} || tr.ClientPortMin != 1024 || tr.ClientPortMax != 20000 {
		t.Fatalf("got versions %x, ports %d–%d", tr.QUICVersions, tr.ClientPortMin, tr.ClientPortMax)
	}
	if mustBuiltin(t, "utp-bt").Transport(false).QUICVersions != [2]uint32{} {
		t.Fatal("an unset versions list should stay zero (keep the deployment's)")
	}
	if got := p.Transport(false).Versions(); len(got) != 2 || got[0] != quicVersion2 {
		t.Fatalf("Versions() = %x", got)
	}
	one, err := CompileJSON([]byte(`{"shaping":1,"transport":{"quic":{"versions":["v2"]},"chrome_parrot":false,"server":{"ignore_client_bandwidth":true}}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := one.Transport(false).Versions(); len(got) != 1 || got[0] != quicVersion2 {
		t.Fatalf("Versions() for a single version = %x; it must not carry the zero padding", got)
	}
	// Comparable and stable, including with the optional booleans set.
	if a, b := one.Transport(false), one.Transport(false); a != b {
		t.Fatal("two Transport() calls on the same program compare unequal")
	}
	for js, advice := range map[string]string{`["v1","v2"]`: "put v2 first", `["v1"]`: "add v2"} {
		v1, err := CompileJSON([]byte(`{"shaping":1,"transport":{"quic":{"versions":`+js+`}}}`), CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n := v1.Notes(); len(n) == 0 || !strings.Contains(n[0], advice) {
			t.Fatalf("%s: want a note advising %q, got %v", js, advice, n)
		}
	}
	if len(p.Notes()) != 0 {
		t.Fatalf("v2 first should not note: %v", p.Notes())
	}
	for name, tr := range map[string]string{
		"unknown version":   `{"quic":{"versions":["v3"]}}`,
		"duplicate version": `{"quic":{"versions":["v1","v1"]}}`,
		"empty versions":    `{"quic":{"versions":[]}}`,
		"privileged port":   `{"client_ports":[80,2000]}`,
		"reversed range":    `{"client_ports":[30000,2000]}`,
		"port too high":     `{"client_ports":[2000,70000]}`,
		"three ports":       `{"client_ports":[1024,2000,99999]}`,
		"one port":          `{"client_ports":[1024]}`,
	} {
		if _, err := CompileJSON([]byte(`{"shaping":1,"transport":`+tr+`}`), CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

func TestTLSSNI(t *testing.T) {
	long := "a-rather-long-subdomain.blocked.example.com"
	for _, tc := range []struct {
		sni, name, want string
		pin             bool
	}{
		{"", "cloudflare.com", "cloudflare.com", false},
		{"keep", "cloudflare.com", "cloudflare.com", false},
		{"none", "cloudflare.com", "", true},
		// CircumVolve's own example (CCS 2026).
		{"punycode_hex", "cloudflare.com", "xn--636c6f7564666c6172652e636f6d", true},
	} {
		p, err := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"`+tc.sni+`"}}}`), CompileOptions{})
		if err != nil {
			t.Fatalf("%q: %v", tc.sni, err)
		}
		tr := p.Transport(false)
		if got := tr.ServerName(tc.name); got != tc.want || tr.RequirePin() != tc.pin {
			t.Errorf("%q: %q pin %v, want %q pin %v", tc.sni, got, tr.RequirePin(), tc.want, tc.pin)
		}
	}
	// A name too long for one label splits its hex across several, each a
	// valid DNS label with its own prefix, and decodes back to the name.
	p, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"punycode_hex"}}}`), CompileOptions{})
	got := p.Transport(false).ServerName(long)
	var hexed strings.Builder
	for _, l := range strings.Split(got, ".") {
		if len(l) > 63 || !strings.HasPrefix(l, "xn--") {
			t.Fatalf("label %q", l)
		}
		hexed.WriteString(strings.TrimPrefix(l, "xn--"))
	}
	if dec, err := hex.DecodeString(hexed.String()); err != nil || string(dec) != long || strings.Contains(got, "blocked") {
		t.Fatalf("%q decodes to %q (%v)", got, dec, err)
	}
	// 117 bytes transform to exactly 253; 118 would be 255, past the DNS
	// limit, and fall back to no SNI rather than the real name.
	for n, want := range map[int]int{117: 253, 118: 0} {
		name := strings.Repeat("a", 60) + "." + strings.Repeat("b", n-61)
		if got := p.Transport(false).ServerName(name); len(got) != want {
			t.Errorf("%d-byte name: %d-byte SNI %q, want %d", n, len(got), got, want)
		}
	}
	if _, err := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"rot13"}}}`), CompileOptions{}); err == nil || !strings.Contains(err.Error(), "tls.sni") {
		t.Fatalf("unknown sni: %v", err)
	}
	a, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"none"}}}`), CompileOptions{})
	b, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"punycode_hex"}}}`), CompileOptions{})
	if a.Hash() == b.Hash() {
		t.Fatal("different SNI transforms share a hash")
	}
	if !strings.Contains(b.Explain(), "sni=punycode_hex (pinned certificate)") {
		t.Fatalf("Explain:\n%s", b.Explain())
	}
}

func TestTLSSNIPunycodeKeyword(t *testing.T) {
	p, err := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"punycode_keyword"}}}`), CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := p.Transport(false)
	if !tr.RequirePin() {
		t.Fatal("a changed SNI must require a pin")
	}
	isSuffix := func(s string) bool {
		if len(s) != 4 {
			return false
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}
	got := tr.ServerName("cloudflare.com")
	l, tld, _ := strings.Cut(got, ".")
	if tld != "com" || !strings.HasPrefix(l, "xn--cloudflare-") || !isSuffix(strings.TrimPrefix(l, "xn--cloudflare-")) {
		t.Fatalf("cloudflare.com became %q, want xn--cloudflare-xxxx.com", got)
	}
	if strings.HasSuffix(got, "cloudflare.com") {
		t.Fatal("the blocklist suffix survived")
	}
	if tr.ServerName("cloudflare.com") != got || tr.ServerName("CloudFlare.com") == "" {
		t.Fatal("the transform isn't stable")
	}
	for name, want := range map[string]string{
		"a.b.example.com":                    "xn--a-*.xn--b-*.xn--example-*.com",
		"xn--bcher-kva.de":                   "", // unchanged would be the real name
		"localhost":                          "xn--localhost-*",
		"example.com.":                       "xn--example-*.com",
		"1.2.3.4":                            "",
		"2001:db8::1":                        "",
		"[2001:db8::1]":                      "",
		"fe80::1%eth0":                       "",
		"example." + strings.Repeat("a", 64): "", // the kept TLD is past 63 bytes
		"a..example.com":                     "",
		strings.Repeat("a", 55) + ".com":     "", // the label would pass 63 bytes
	} {
		got := tr.ServerName(name)
		if want == "" {
			if got != "" {
				t.Errorf("%q became %q, want no SNI", name, got)
			}
			continue
		}
		gl, wl := strings.Split(got, "."), strings.Split(want, ".")
		if len(gl) != len(wl) {
			t.Errorf("%q became %q, want %s", name, got, want)
			continue
		}
		for i := range wl {
			if pre, ok := strings.CutSuffix(wl[i], "*"); ok {
				if !strings.HasPrefix(gl[i], pre) || !isSuffix(strings.TrimPrefix(gl[i], pre)) {
					t.Errorf("%q label %d is %q, want %sxxxx", name, i, gl[i], pre)
				}
			} else if gl[i] != wl[i] {
				t.Errorf("%q label %d is %q, want %q", name, i, gl[i], wl[i])
			}
		}
	}
	if !strings.Contains(p.Explain(), "sni=punycode_keyword (pinned certificate)") {
		t.Fatalf("Explain:\n%s", p.Explain())
	}
	h, _ := CompileJSON([]byte(`{"shaping":1,"transport":{"tls":{"sni":"punycode_hex"}}}`), CompileOptions{})
	if h.Hash() == p.Hash() {
		t.Fatal("punycode_hex and punycode_keyword share a hash")
	}
}
