package glamour

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DNSProfile is what a DNSClient needs for one country (§17.6): resolvers
// the censor leaves reachable, the strategies that get honest answers
// through them, and addresses seen in poisoned answers. `glamour dns
// probe` and `select` measure it in-country; lantern-cloud delivers it.
type DNSProfile struct {
	// Country is the ISO 3166-1 alpha-2 code the profile was measured in.
	Country string `json:"country,omitempty"`
	// Resolvers, in order of preference: an address, with :53 implied.
	Resolvers []string `json:"resolvers"`
	// Strategies are specs with dns.query rules, in order of preference;
	// null sends the query unshaped.
	Strategies []json.RawMessage `json:"strategies,omitempty"`
	// Reject lists addresses or prefixes whose answers are poisoned.
	Reject []string `json:"reject,omitempty"`
}

// ParseDNSProfile parses and checks a profile: every resolver and reject
// entry parses, and every strategy compiles with dns.query rules.
func ParseDNSProfile(b []byte) (*DNSProfile, error) {
	var p DNSProfile
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("glamour: dns profile: %w", err)
	}
	if _, err := p.ClientConfig(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ClientConfig compiles the profile into a DNSClientConfig, with an Accept
// that refuses answers carrying a rejected or bogon address (DNSAccept).
// The caller may set the rest: Timeout, Dial, Seed.
func (p *DNSProfile) ClientConfig() (DNSClientConfig, error) {
	var cfg DNSClientConfig
	if len(p.Resolvers) == 0 {
		return cfg, errors.New("glamour: dns profile: no resolvers")
	}
	for _, r := range p.Resolvers {
		ap, err := parseResolverAddr(r)
		if err != nil {
			return cfg, fmt.Errorf("glamour: dns profile: resolver %q: %w", r, err)
		}
		cfg.Resolvers = append(cfg.Resolvers, ap)
	}
	for i, raw := range p.Strategies {
		if string(raw) == "null" {
			cfg.Strategies = append(cfg.Strategies, nil)
			continue
		}
		prog, err := CompileJSON(raw, CompileOptions{})
		if err != nil {
			return cfg, fmt.Errorf("glamour: dns profile: strategy %d: %w", i, err)
		}
		if !prog.HasDNSRules() {
			return cfg, fmt.Errorf("glamour: dns profile: strategy %d has no dns.query rules", i)
		}
		cfg.Strategies = append(cfg.Strategies, prog)
	}
	var reject []netip.Prefix
	for _, r := range p.Reject {
		pf, err := parsePrefixOrAddr(r)
		if err != nil {
			return cfg, fmt.Errorf("glamour: dns profile: reject %q: %w", r, err)
		}
		min := minRejectBits6
		if pf.Addr().Is4() {
			min = minRejectBits4
		}
		if pf.Bits() < min {
			return cfg, fmt.Errorf("glamour: dns profile: reject %q: wider than /%d", r, min)
		}
		reject = append(reject, pf)
	}
	cfg.Accept = DNSAccept(reject)
	return cfg, nil
}

// DNSBogons are the ranges no honest answer carries: multicast and the
// reserved space above it. Every other range an injector answers with is
// some public name's somewhere (loopback for localtest.me and blocklists,
// 0.0.0.0 and private ranges for nip.io, Iran's 10.10.34.0/24 inside
// some network), so it goes in that country's measured reject list.
var DNSBogons = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("ff00::/8"),
}

// Reject entries are refused for every name, so a profile may not reject
// more than a /8 of IPv4 or a /32 of IPv6 at once.
const (
	minRejectBits4 = 8
	minRejectBits6 = 32
)

// DNSAccept returns an Accept for DNSClientConfig that refuses an answer
// carrying an address in reject or in DNSBogons, a v4-mapped one read as
// IPv4 (so reject holds IPv4 prefixes for IPv4, as ClientConfig folds
// them). An answer with no addresses (NXDOMAIN, no data, a CNAME alone)
// passes: an injector that forges one of those isn't caught here.
func DNSAccept(reject []netip.Prefix) func(resp []byte) bool {
	all := append(append([]netip.Prefix(nil), DNSBogons...), reject...)
	return func(resp []byte) bool {
		for _, a := range DNSAnswerAddrs(resp) {
			for _, pf := range all {
				if pf.Contains(a.Unmap()) {
					return false
				}
			}
		}
		return true
	}
}

// DNSAnswerAddrs returns the addresses of a response's A and AAAA answers.
func DNSAnswerAddrs(resp []byte) []netip.Addr {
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
	var out []netip.Addr
	for range an {
		_, next, ok := readDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			return out
		}
		typ := binary.BigEndian.Uint16(resp[next:])
		n := int(binary.BigEndian.Uint16(resp[next+8:]))
		rd := next + 10
		if rd+n > len(resp) {
			return out
		}
		switch {
		case typ == 1 && n == 4:
			out = append(out, netip.AddrFrom4([4]byte(resp[rd:rd+4])))
		case typ == 28 && n == 16:
			out = append(out, netip.AddrFrom16([16]byte(resp[rd:rd+16])))
		}
		off = rd + n
	}
	return out
}

// parseResolverAddr parses "ip", "[ip]" or "ip:port", the port 53 if
// absent; a v4-mapped address is read as IPv4. An IPv6 address with a
// port must be bracketed: "2001:db8::1:53" is that address, on port 53.
func parseResolverAddr(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, aerr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
		if aerr != nil {
			return netip.AddrPort{}, aerr
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("port 0")
	}
	if a := ap.Addr().Unmap(); a.IsUnspecified() || a.IsMulticast() {
		return netip.AddrPort{}, errors.New("not a unicast address")
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// parsePrefixOrAddr parses a prefix, or an address as its own prefix; a
// v4-mapped one is read as IPv4, so it matches A answers.
func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, aerr
		}
		pf = netip.PrefixFrom(a, a.BitLen())
	}
	if a := pf.Addr(); a.Is4In6() {
		if pf.Bits() < 96 {
			return netip.Prefix{}, errors.New("a v4-mapped prefix must be /96 or longer")
		}
		pf = netip.PrefixFrom(a.Unmap(), pf.Bits()-96)
	}
	return pf.Masked(), nil
}
