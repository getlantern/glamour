package interop

import (
	"net"
	"testing"
	"time"

	"github.com/getlantern/glamour"
	"github.com/miekg/dns"
)

// dnsStrategies are the dns.query trees of CircumVolve's evolved China
// programs (DESIGN §17.1), each as a spec, with whether a miekg/dns server,
// the library many Go resolvers build on, answers the query's own question.
// Its default accept policy refuses a query of more than one question with
// FORMERR, and counts that disagree with the records don't parse; public
// resolvers differ (CircumVolve's China programs got answers from them), so
// which ones answer is the live test's to say (dns_live_test.go).
var dnsStrategies = []struct {
	name, steps string
	answers     bool
}{
	{"case randomization", `{"encode":{"field":"question.name","case":"random"}}`, true},
	{"compression pointer", `{"insert":{"record":"question","copy":"pointer","type":255}}`, false},
	{"pointer chain", `{"encode":{"field":"question.name","chain":12}}`, true},
	{"pointer chain via answer", `{"encode":{"field":"question.name","chain":12,"via":"answer"}}`, true},
	{"edns0", `{"insert":{"record":"opt","udp_size":4096,"options":[{"code":10,"size":8}]}}`, true},
	{"multi-question qclass", `{"insert":{"record":"question","copy":"labels","class":3}},{"insert":{"record":"question","copy":"pointer","type":255,"class":4}}`, false},
	{"multi-question decoy", `{"insert":{"record":"question","name":"example.com"}}`, false},
	{"flags", `{"tamper":{"field":"header.flags","op":"or","value":560}}`, true},
	{"trailing bytes", `{"pad":{"trail":8}}`, true},
	{"count mismatch", `{"tamper":{"field":"header.qdcount","value":3}}`, false},
}

func dnsShaper(t *testing.T, steps string) *glamour.DNSShaper {
	t.Helper()
	p, err := glamour.CompileJSON([]byte(`{"shaping":1,"rules":[{"on":{"unit":"dns.query","dir":"out"},"do":[`+steps+`]}]}`), glamour.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var seed [32]byte
	sh, err := p.NewDNSShaper(glamour.Env{Seed: &seed})
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

// TestDNSStrategiesAgainstMiekg sends every strategy's shaped query to a
// local miekg/dns server, which answers the question it reads first, and
// checks the client takes the answer (DNSResponseMatches) exactly when the
// server could parse the query.
func TestDNSStrategiesAgainstMiekg(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
		}
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	for _, s := range dnsStrategies {
		t.Run(s.name, func(t *testing.T) {
			sh := dnsShaper(t, s.steps)
			q := new(dns.Msg)
			q.SetQuestion("client-cdn4.hola.org.", dns.TypeA)
			raw, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			shaped := sh.Shape(raw)
			if string(shaped) == string(raw) {
				t.Fatal("not shaped")
			}
			c, err := net.Dial("udp", pc.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.Write(shaped)
			c.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 1500)
			n, err := c.Read(buf)
			if !s.answers {
				// A refusal: FORMERR, which DNSResponseMatches still
				// pairs with the query, so a client must read the rcode.
				if err != nil {
					t.Fatalf("no reply: %v", err)
				}
				if !glamour.DNSResponseMatches(raw, buf[:n]) {
					t.Fatalf("the refusal didn't pair: %x", buf[:n])
				}
				m := new(dns.Msg)
				if err := m.Unpack(buf[:n]); err != nil || m.Rcode != dns.RcodeFormatError || len(m.Answer) > 0 {
					t.Fatalf("not a FORMERR: %v %v", m, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("no answer: %v", err)
			}
			if !glamour.DNSResponseMatches(raw, buf[:n]) {
				t.Fatalf("the client refused the answer %x", buf[:n])
			}
			m := new(dns.Msg)
			if err := m.Unpack(buf[:n]); err != nil || len(m.Answer) != 1 {
				t.Fatalf("answer %v, %v", m, err)
			}
		})
	}
}
