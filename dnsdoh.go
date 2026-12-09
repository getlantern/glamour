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
)

// DoHResolver is a DNSTrusted over DNS-over-HTTPS (RFC 8484). Give it a
// Client whose Transport goes through a proxy out of the country, so the
// censor sees neither the lookups nor their answers. Autonomous systems
// come from Team Cymru's DNS (origin.asn.cymru.com) over the same path.
type DoHResolver struct {
	URL    string
	Client *http.Client // nil means http.DefaultClient
}

// Exchange sends a query for name and returns the response.
func (d *DoHResolver) Exchange(ctx context.Context, name string, qtype uint16) ([]byte, error) {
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
	c := d.Client
	if c == nil {
		c = http.DefaultClient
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
	return DNSTrustedAnswer{Rcode: rcode, Addrs: DNSAnswerAddrs(resp)}, nil
}

// ASNs returns the ASes that originate a, from Team Cymru's DNS.
func (d *DoHResolver) ASNs(ctx context.Context, a netip.Addr) ([]uint32, error) {
	resp, err := d.Exchange(ctx, cymruName(a), 16)
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, txt := range dnsAnswerTXT(resp) {
		// "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11", the first field
		// listing every origin AS.
		first, _, _ := strings.Cut(txt, "|")
		for _, f := range strings.Fields(first) {
			if n, err := strconv.ParseUint(f, 10, 32); err == nil {
				out = append(out, uint32(n))
			}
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

// dnsAnswerTXT returns the TXT answers of a response, each one's strings
// joined.
func dnsAnswerTXT(resp []byte) []string {
	if len(resp) < dnsHeaderLen {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(resp[4:])), int(binary.BigEndian.Uint16(resp[6:]))
	off := dnsHeaderLen
	for range qd {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return nil
		}
		off = next + 4
	}
	var out []string
	for range an {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return out
		}
		typ := binary.BigEndian.Uint16(resp[next:])
		rd, n := next+10, int(binary.BigEndian.Uint16(resp[next+8:]))
		if rd+n > len(resp) {
			return out
		}
		if typ == 16 {
			var sb strings.Builder
			for at := rd; at < rd+n; {
				l := int(resp[at])
				if at+1+l > rd+n {
					break
				}
				sb.Write(resp[at+1 : at+1+l])
				at += 1 + l
			}
			out = append(out, sb.String())
		}
		off = rd + n
	}
	return out
}
