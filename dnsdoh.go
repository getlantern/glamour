package glamour

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// DoHResolver is a DNSTrusted over DNS-over-HTTPS (RFC 8484). Give it a
// Client whose Transport goes through a proxy out of the country, so the
// censor sees neither the lookups nor their answers. Autonomous systems
// come from Team Cymru's DNS (origin.asn.cymru.com) over the same path.
type DoHResolver struct {
	URL    string
	Client *http.Client // nil means http.DefaultClient
}

// dohTimeout bounds an exchange when neither ctx nor the client does.
const dohTimeout = 15 * time.Second

// Exchange sends a query for name and returns the response: whole (TC
// clear), over HTTPS, with no redirect followed.
func (d *DoHResolver) Exchange(ctx context.Context, name string, qtype uint16) ([]byte, error) {
	if !strings.HasPrefix(strings.ToLower(d.URL), "https://") {
		return nil, errors.New("glamour: doh: the URL must be https")
	}
	q, err := newDNSQuery(name, qtype)
	if err != nil {
		return nil, err
	}
	q[0], q[1] = 0, 0 // RFC 8484 §4.1: an ID of 0, for caching
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(q))
	if err != nil {
		return nil, fmt.Errorf("glamour: doh: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	c := *http.DefaultClient // its transport, as the application set it up
	if d.Client != nil {
		c = *d.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if _, ok := ctx.Deadline(); !ok && c.Timeout == 0 {
		c.Timeout = dohTimeout
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("glamour: doh: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("glamour: doh: %s", res.Status)
	}
	resp, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("glamour: doh: %w", err)
	}
	if !DNSResponseMatches(q, resp) {
		return nil, errors.New("glamour: doh: the response doesn't answer the query")
	}
	if resp[2]&0x02 != 0 {
		return nil, errors.New("glamour: doh: the response is truncated")
	}
	return resp, nil
}

// Lookup resolves name over DoH.
func (d *DoHResolver) Lookup(ctx context.Context, name string, qtype uint16) (DNSTrustedAnswer, error) {
	resp, err := d.Exchange(ctx, name, qtype)
	if err != nil {
		return DNSTrustedAnswer{}, err
	}
	rcode := dnsRcode(resp)
	if rcode != 0 && rcode != 3 {
		return DNSTrustedAnswer{}, fmt.Errorf("glamour: doh: %s: rcode %d", name, rcode)
	}
	if _, err := dnsAnswerTXT(resp); err != nil { // every advertised record decodes
		return DNSTrustedAnswer{}, fmt.Errorf("glamour: doh: %s: %w", name, err)
	}
	return DNSTrustedAnswer{Rcode: rcode, Addrs: DNSAnswerAddrs(resp)}, nil
}

// ASNs returns the ASes that originate a, from Team Cymru's DNS: none for
// an address it has no route for (NXDOMAIN), an error if the lookup
// failed.
func (d *DoHResolver) ASNs(ctx context.Context, a netip.Addr) ([]uint32, error) {
	if !a.IsValid() {
		return nil, errors.New("glamour: doh: no address")
	}
	resp, err := d.Exchange(ctx, cymruName(a), 16)
	if err != nil {
		return nil, err
	}
	txts, err := dnsAnswerTXT(resp)
	if err != nil {
		return nil, err
	}
	switch rcode := dnsRcode(resp); rcode {
	case 0:
	case 3:
		return nil, nil
	default:
		return nil, fmt.Errorf("glamour: doh: AS of %s: rcode %d", a, rcode)
	}
	var out []uint32
	for _, txt := range txts {
		// "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11", the first field
		// listing every origin AS.
		first, _, _ := strings.Cut(txt, "|")
		if strings.TrimSpace(first) == "" {
			return nil, fmt.Errorf("glamour: doh: AS of %s: an empty origin", a)
		}
		for _, f := range strings.Fields(first) {
			n, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("glamour: doh: AS of %s: %q", a, f)
			}
			out = append(out, uint32(n))
		}
	}
	return out, nil
}

// cymruName is the name Team Cymru answers a's origin ASes at.
func cymruName(a netip.Addr) string {
	a = a.Unmap()
	var labels []string
	if a.Is4() {
		b := a.As4()
		for i := 3; i >= 0; i-- {
			labels = append(labels, strconv.Itoa(int(b[i])))
		}
		return strings.Join(labels, ".") + ".origin.asn.cymru.com"
	}
	b := a.As16()
	for i := 15; i >= 0; i-- {
		labels = append(labels, strconv.FormatUint(uint64(b[i]&0x0f), 16), strconv.FormatUint(uint64(b[i]>>4), 16))
	}
	return strings.Join(labels, ".") + ".origin6.asn.cymru.com"
}

// errDNSMalformed is a response dnsAnswerTXT can't walk.
var errDNSMalformed = errors.New("glamour: doh: a malformed response")

// dnsAnswerTXT returns the TXT answers of a response, each one's strings
// joined, or an error if its question and answer records can't all be
// decoded, an A or AAAA record's data included.
func dnsAnswerTXT(resp []byte) ([]string, error) {
	if len(resp) < dnsHeaderLen {
		return nil, errDNSMalformed
	}
	qd, an := int(binary.BigEndian.Uint16(resp[4:])), int(binary.BigEndian.Uint16(resp[6:]))
	off := dnsHeaderLen
	for range qd {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return nil, errDNSMalformed
		}
		off = next + 4
	}
	var out []string
	for range an {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return nil, errDNSMalformed
		}
		typ := binary.BigEndian.Uint16(resp[next:])
		rd, n := next+10, int(binary.BigEndian.Uint16(resp[next+8:]))
		if rd+n > len(resp) || typ == 1 && n != 4 || typ == 28 && n != 16 {
			return nil, errDNSMalformed
		}
		if typ == 16 {
			var sb strings.Builder
			for at := rd; at < rd+n; {
				l := int(resp[at])
				if at+1+l > rd+n {
					return nil, errDNSMalformed
				}
				sb.Write(resp[at+1 : at+1+l])
				at += 1 + l
			}
			out = append(out, sb.String())
		}
		off = rd + n
	}
	return out, nil
}
