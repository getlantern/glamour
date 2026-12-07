package glamour

import (
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"slices"
	"strings"
	"time"
)

// TransportSpec carries every knob hysteria2 and its QUIC stack expose, so a
// track can tune them through the spec, mutate them as bandit arms, and
// reach clients without new code (§3.3). Every field is optional: an unset
// field leaves the deployment's own value in place.
type TransportSpec struct {
	QUIC *QUICSpec `json:"quic,omitempty"`
	// UpMbps and DownMbps select Brutal congestion control at these rates;
	// absent leaves BBR.
	UpMbps   *int `json:"up_mbps,omitempty"`
	DownMbps *int `json:"down_mbps,omitempty"`
	// BBRProfile is "standard", "conservative" or "aggressive".
	BBRProfile string `json:"bbr_profile,omitempty"`
	// HopIntervalMS and HopIntervalMaxMS set the port-hopping interval: a
	// fixed interval, or a random one in [min, max]. The ports themselves are
	// deployment config, not part of the spec.
	HopIntervalMS    *int `json:"hop_interval_ms,omitempty"`
	HopIntervalMaxMS *int `json:"hop_interval_max_ms,omitempty"`
	// ChromeParrot makes the client's QUIC transport parameters mimic
	// Chrome's.
	ChromeParrot *bool `json:"chrome_parrot,omitempty"`
	// ClientPorts is the range [low, high] the client binds its UDP source
	// port in. The GFW skips flows whose source port, as it observes it, is
	// at most the destination port (Zohaib et al., USENIX Security 2025,
	// §3.3). A low local range against a high server port exempts the flow
	// only when that port reaches the GFW unchanged: a NAT or carrier-grade
	// NAT between client and censor may rewrite it to any port, possibly one
	// above the server's, and then this knob does nothing. Without it, even an
	// un-NATed iOS client (ephemeral ports 49152–65535) is exempt only against
	// port 65535. The outbound's dialer applies it. Keeping the range's top at
	// or below the lowest server port (including every hop port) is the
	// deployer's job, since server ports are deployment config the spec
	// doesn't see.
	ClientPorts []int `json:"client_ports,omitempty"`
	// TLS holds knobs for the client's TLS ClientHello.
	TLS *TLSSpec `json:"tls,omitempty"`
	// Server holds knobs only the inbound applies.
	Server *ServerTransportSpec `json:"server,omitempty"`
}

// TLSSpec holds the client's TLS knobs. They are transforms, not values, so
// a spec stays free of any track's domain and the bandit can assign one arm
// to any track.
type TLSSpec struct {
	// SNI transforms the server name the track dials with: "keep" (the
	// default), "punycode_hex" (CircumVolve's xn-- plus the hex of the
	// name's ASCII bytes, which no keyword blocklist matches),
	// "punycode_keyword" (the evolved variant: each label but the last
	// keeps its text inside a fake punycode label, so cloudflare.com
	// becomes xn--cloudflare-xxxx.com and no longer matches a blocklist
	// suffix) or "none" (no server_name extension). Anything but "keep" means the client must
	// verify the server by a pinned certificate (Transport.RequirePin).
	SNI string `json:"sni,omitempty"`
}

// QUICSpec mirrors sing-quic's QUICOptions.
type QUICSpec struct {
	InitialPacketSize       *int    `json:"initial_packet_size,omitempty"`
	DisablePathMTUDiscovery *bool   `json:"disable_path_mtu_discovery,omitempty"`
	IdleTimeoutMS           *int    `json:"idle_timeout_ms,omitempty"`
	KeepAlivePeriodMS       *int    `json:"keep_alive_period_ms,omitempty"`
	StreamReceiveWindow     *uint64 `json:"stream_receive_window,omitempty"`
	ConnectionReceiveWindow *uint64 `json:"connection_receive_window,omitempty"`
	// Versions lists the QUIC versions to offer, most preferred first: "v1"
	// (RFC 9000) and "v2" (RFC 9369). Both the GFW and Russia's TSPU match
	// only QUIC v1's plaintext version bytes, so v2 evades their SNI filters
	// (Zohaib et al. §3.6; Heitmann et al., FOCI 2026, §3). The server must
	// accept every version listed.
	Versions             []string `json:"versions,omitempty"`
	MaxConcurrentStreams *int     `json:"max_concurrent_streams,omitempty"`
}

// ServerTransportSpec holds inbound-only knobs.
type ServerTransportSpec struct {
	IgnoreClientBandwidth *bool `json:"ignore_client_bandwidth,omitempty"`
	UDPTimeoutMS          *int  `json:"udp_timeout_ms,omitempty"`
}

// Transport is the effective hysteria2 and QUIC configuration a spec asks
// for. Zero durations and sizes, empty strings and OptUnset values mean "not set
// by the spec": keep the deployment's value. The client applies it over its
// hysteria2 ClientOptions (and the inbound over ServiceOptions), so spec
// values win over the sing-box JSON.
type Transport struct {
	InitialPacketSize       int
	DisablePathMTUDiscovery bool
	IdleTimeout             time.Duration
	KeepAlivePeriod         time.Duration
	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	MaxConcurrentStreams    int
	// SendBPS and ReceiveBPS are bytes per second, as sing-quic takes them.
	// SendSet and ReceiveSet report whether the spec set each direction; an
	// unset direction keeps the deployment's rate, and a set zero means BBR.
	SendBPS, ReceiveBPS uint64
	SendSet, ReceiveSet bool
	BBRProfile          string
	HopInterval         time.Duration
	HopIntervalMax      time.Duration
	ChromeParrot        Opt
	// QUICVersions are wire codepoints in preference order, zero-filled;
	// all zero means keep the deployment's. Pass Versions() to quic-go, never
	// the array itself: a zero entry is an invalid version. Only the first is
	// what a censor sees, since quic-go opens with it. ClientPortMin and
	// ClientPortMax are zero when unset.
	QUICVersions                 [2]uint32
	ClientPortMin, ClientPortMax int

	// SNI is the server-name transform; SNIKeep, the zero value, leaves the
	// name alone. Apply it with ServerName.
	SNI SNIMode

	IgnoreClientBandwidth Opt
	UDPTimeout            time.Duration
}

// SNIMode is a server-name transform.
type SNIMode uint8

const (
	SNIKeep SNIMode = iota
	SNIPunycodeHex
	SNINone
	SNIPunycodeKeyword
)

// sniModes names the modes, indexed by SNIMode.
var sniModes = []string{"keep", "punycode_hex", "none", "punycode_keyword"}

// maxLabelHex is the hex that fits one DNS label after the "xn--" prefix.
const maxLabelHex = 63 - len("xn--")

// maxHostname is the longest DNS name in text form (RFC 1035 §2.3.4).
const maxHostname = 253

// ServerName returns the name the client's ClientHello carries for a track
// that dials name: name itself, "" for no SNI, the punycode-keyword form
// (see punycodeKeyword) or the punycode-hex form. The hex form is "xn--" followed by the hex of name's bytes (CircumVolve,
// CCS 2026: cloudflare.com becomes xn--636c6f7564666c6172652e636f6d). A
// name longer than 29 bytes doesn't fit one 63-byte label, so its hex is
// split across labels of at most 59 hex digits, each with its own prefix.
// A name over 117 bytes would transform past the 253-byte DNS limit, so it
// gets no SNI instead: never the real name, and the pin RequirePin demands
// still authenticates the server.
func (t Transport) ServerName(name string) string {
	switch t.SNI {
	case SNINone:
		return ""
	case SNIPunycodeHex:
		h := hex.EncodeToString([]byte(name))
		var labels []string
		for len(h) > 0 {
			n := min(len(h), maxLabelHex)
			labels = append(labels, "xn--"+h[:n])
			h = h[n:]
		}
		if out := strings.Join(labels, "."); len(out) <= maxHostname {
			return out
		}
		return ""
	case SNIPunycodeKeyword:
		return punycodeKeyword(name)
	}
	return name
}

// punycodeKeyword rewrites each label of name but the last (the TLD) as
// "xn--" + label + "-" + four base-36 characters, the shape of CircumVolve's
// evolved SNI (xn--cloudflare-9z0a.com). The suffix is a hash of the
// label, so a name always maps to the same SNI. It isn't valid punycode,
// which no endpoint checks. A label that already starts with "xn--" stays
// as it is. A name it would leave unchanged (every label but the TLD
// already punycode), an IP literal, or a result past a DNS limit gets no
// SNI, never the real name. A trailing dot is dropped.
func punycodeKeyword(name string) string {
	name = strings.TrimSuffix(name, ".")
	ip, _, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"), "%")
	if name == "" || net.ParseIP(ip) != nil {
		return "" // no hostname to transform; crypto/tls sends no SNI for an IP
	}
	labels := strings.Split(name, ".")
	if slices.Contains(labels, "") {
		return "" // not a hostname
	}
	last := len(labels) - 1
	if last == 0 {
		last = 1 // a single label has no TLD to keep
	}
	for i := range labels[:last] {
		l := labels[i]
		if strings.HasPrefix(strings.ToLower(l), "xn--") {
			continue
		}
		h := fnv.New32a()
		h.Write([]byte(strings.ToLower(l)))
		v := h.Sum32()
		var suf [4]byte
		for j := range suf {
			suf[j] = "abcdefghijklmnopqrstuvwxyz0123456789"[v%36]
			v /= 36
		}
		l = "xn--" + l + "-" + string(suf[:])
		if len(l) > 63 {
			return ""
		}
		labels[i] = l
	}
	for _, l := range labels {
		if len(l) > 63 {
			return "" // every label, kept or rewritten, must be a valid DNS label
		}
	}
	if out := strings.Join(labels, "."); len(out) <= maxHostname && !strings.EqualFold(out, name) {
		return out
	}
	return ""
}

// RequirePin reports whether the client must verify the server by a pinned
// certificate rather than by name. It does whenever the SNI is changed or
// removed: the certificate can't match the name sent, and skipping
// verification instead would let anyone in the path impersonate the server.
// A client that has no pin for the track must refuse to dial.
func (t Transport) RequirePin() bool { return t.SNI != SNIKeep }

// Opt is an optional boolean: unset (keep the deployment's value), on or
// off. A value type, unlike *bool, so Transport stays comparable with ==.
// Only the three constants are valid; == compares the raw value.
type Opt uint8

const (
	OptUnset Opt = iota
	OptOn
	OptOff
)

// Get returns the value and whether the spec set it. Values other than the
// three constants are invalid and read as unset.
func (o Opt) Get() (value, set bool) { return o == OptOn, o == OptOn || o == OptOff }

func optOf(b *bool) Opt {
	switch {
	case b == nil:
		return OptUnset
	case *b:
		return OptOn
	}
	return OptOff
}

// Versions returns the QUIC versions to offer, in order, without the zero
// padding, or nil to keep the deployment's. Convert each to quic.Version
// for quic-go's Config.Versions.
func (t Transport) Versions() []uint32 {
	var out []uint32
	for _, v := range t.QUICVersions {
		if v != 0 {
			out = append(out, v)
		}
	}
	return out
}

// Bounds on transport knobs. They keep a spec from exhausting a phone's
// memory or battery: the receive-window caps are hysteria2's own defaults,
// which an iOS network extension can only just afford, and clients may
// clamp further.
const (
	minPacketSize        = 1200
	maxPacketSize        = 1452
	minIdleTimeoutMS     = 4000
	maxIdleTimeoutMS     = 600000
	minKeepAliveMS       = 1000
	maxStreamWindow      = 8 << 20
	maxConnWindow        = 20 << 20
	minStreamWindow      = 16 << 10
	maxConcurrentStreams = 1024
	maxMbps              = 10000
	minHopIntervalMS     = 5000
	maxHopIntervalMS     = 3600000
	maxUDPTimeoutMS      = 3600000
	bytesPerMbps         = 125000
)

func (p *Program) compileTransport(t *TransportSpec) error {
	if t == nil {
		return nil
	}
	out := &p.transport
	inRange := func(name string, v *int, lo, hi int) (int, error) {
		if v == nil {
			return 0, nil
		}
		if *v < lo || *v > hi {
			return 0, fmt.Errorf("%s: %d is outside %d–%d", name, *v, lo, hi)
		}
		return *v, nil
	}
	ms := func(v int) time.Duration { return time.Duration(v) * time.Millisecond }
	var errs []error
	try := func(name string, v *int, lo, hi int) int {
		n, err := inRange(name, v, lo, hi)
		errs = append(errs, err)
		return n
	}
	if q := t.QUIC; q != nil {
		// The Initial must still fit the path once the framing overhead is
		// added; above 1232 it relies on the path's real MTU.
		hi := maxPacketSize
		if p.HasFraming() {
			hi = min(hi, p.lim.wire) - p.overhead // framed datagrams are held to the wire cap
		}
		out.InitialPacketSize = try("quic.initial_packet_size", q.InitialPacketSize, minPacketSize, hi)
		if q.InitialPacketSize != nil && *q.InitialPacketSize+p.overhead > capPaddedNoDF {
			p.warnings = append(p.warnings, fmt.Sprintf(
				"transport.quic.initial_packet_size %d plus %d bytes of overhead exceeds the 1232-byte UDP payload that fits a 1280-byte IPv6 MTU; paths with a smaller MTU will drop the Initial",
				*q.InitialPacketSize, p.overhead))
		}
		// A rewrite never takes an Initial past max(1232, the size QUIC
		// wrote), so a large initial_packet_size costs the rewrite its room,
		// not the path its MTU.
		if g := p.initialGrowth(); q.InitialPacketSize != nil && g > 0 && *q.InitialPacketSize+g > capPaddedNoDF {
			p.notes = append(p.notes, fmt.Sprintf(
				"transport.quic.initial_packet_size %d leaves Initial rewrites %d of the %d bytes reserved for them; an Initial whose rewrite doesn't fit goes out as QUIC wrote it",
				*q.InitialPacketSize, max(0, capPaddedNoDF-*q.InitialPacketSize), g))
		}
		if q.DisablePathMTUDiscovery != nil {
			out.DisablePathMTUDiscovery = *q.DisablePathMTUDiscovery
		}
		out.IdleTimeout = ms(try("quic.idle_timeout_ms", q.IdleTimeoutMS, minIdleTimeoutMS, maxIdleTimeoutMS))
		out.KeepAlivePeriod = ms(try("quic.keep_alive_period_ms", q.KeepAlivePeriodMS, minKeepAliveMS, maxIdleTimeoutMS))
		if out.IdleTimeout > 0 && out.KeepAlivePeriod >= out.IdleTimeout {
			errs = append(errs, errors.New("quic.keep_alive_period_ms must be shorter than idle_timeout_ms"))
		}
		if v := q.StreamReceiveWindow; v != nil {
			if *v < minStreamWindow || *v > maxStreamWindow {
				errs = append(errs, fmt.Errorf("quic.stream_receive_window: %d is outside %d–%d", *v, minStreamWindow, maxStreamWindow))
			}
			out.StreamReceiveWindow = *v
		}
		if v := q.ConnectionReceiveWindow; v != nil {
			if *v < minStreamWindow || *v > maxConnWindow {
				errs = append(errs, fmt.Errorf("quic.connection_receive_window: %d is outside %d–%d", *v, minStreamWindow, maxConnWindow))
			}
			out.ConnectionReceiveWindow = *v
		}
		if out.StreamReceiveWindow > 0 && out.ConnectionReceiveWindow > 0 && out.StreamReceiveWindow > out.ConnectionReceiveWindow {
			errs = append(errs, errors.New("quic.stream_receive_window exceeds connection_receive_window"))
		}
		out.MaxConcurrentStreams = try("quic.max_concurrent_streams", q.MaxConcurrentStreams, 1, maxConcurrentStreams)
		if q.Versions != nil {
			if len(q.Versions) == 0 {
				errs = append(errs, errors.New("quic.versions: list at least one version"))
			}
			seen := map[uint32]bool{}
			for _, v := range q.Versions {
				code, ok := map[string]uint32{"v1": quicVersion1, "v2": quicVersion2}[v]
				if !ok {
					errs = append(errs, fmt.Errorf("quic.versions: %q is not v1 or v2", v))
					continue
				}
				if seen[code] {
					errs = append(errs, fmt.Errorf("quic.versions: %q is listed twice", v))
				}
				if !seen[code] {
					out.QUICVersions[len(seen)] = code
				}
				seen[code] = true
			}
		}
	}
	if t.UpMbps != nil {
		out.SendSet = true
		out.SendBPS = uint64(try("up_mbps", t.UpMbps, 0, maxMbps)) * bytesPerMbps
	}
	if t.DownMbps != nil {
		out.ReceiveSet = true
		out.ReceiveBPS = uint64(try("down_mbps", t.DownMbps, 0, maxMbps)) * bytesPerMbps
	}
	switch t.BBRProfile {
	case "", "standard", "conservative", "aggressive":
		out.BBRProfile = t.BBRProfile
	default:
		errs = append(errs, fmt.Errorf("bbr_profile must be standard, conservative or aggressive, not %q", t.BBRProfile))
	}
	out.HopInterval = ms(try("hop_interval_ms", t.HopIntervalMS, minHopIntervalMS, maxHopIntervalMS))
	out.HopIntervalMax = ms(try("hop_interval_max_ms", t.HopIntervalMaxMS, minHopIntervalMS, maxHopIntervalMS))
	if out.HopIntervalMax > 0 && out.HopIntervalMax < out.HopInterval {
		errs = append(errs, errors.New("hop_interval_max_ms is below hop_interval_ms"))
	}
	if out.HopIntervalMax > 0 && out.HopInterval == 0 {
		errs = append(errs, errors.New("hop_interval_max_ms needs hop_interval_ms"))
	}
	out.ChromeParrot = optOf(t.ChromeParrot)
	if tl := t.TLS; tl != nil {
		switch tl.SNI {
		case "", "keep":
		case "punycode_hex":
			out.SNI = SNIPunycodeHex
		case "none":
			out.SNI = SNINone
		case "punycode_keyword":
			out.SNI = SNIPunycodeKeyword
		default:
			errs = append(errs, fmt.Errorf("tls.sni must be keep, punycode_hex, punycode_keyword or none, not %q", tl.SNI))
		}
	}
	if r := t.ClientPorts; r != nil {
		// A list rather than [2]int: encoding/json silently drops extra array
		// elements, and two spellings of a spec must not share a hash.
		switch {
		case len(r) != 2:
			errs = append(errs, fmt.Errorf("client_ports: want [low, high], got %d values", len(r)))
		case r[0] < 1024 || r[1] > 65535 || r[0] > r[1]:
			// Unprivileged ports only: a client can't bind below 1024 without root.
			errs = append(errs, fmt.Errorf("client_ports: [%d, %d] must be a range within 1024–65535", r[0], r[1]))
		default:
			out.ClientPortMin, out.ClientPortMax = r[0], r[1]
		}
	}
	if s := t.Server; s != nil {
		out.IgnoreClientBandwidth = optOf(s.IgnoreClientBandwidth)
		out.UDPTimeout = ms(try("server.udp_timeout_ms", s.UDPTimeoutMS, 1000, maxUDPTimeoutMS))
	}
	return errors.Join(errs...)
}

// Transport returns the hysteria2 and QUIC configuration for this spec. df
// reports whether the socket under the engine has Don't Fragment set. The
// initial packet size and PMTUD setting are always filled in: from the spec
// when it sets them, otherwise from the overhead (§6). Path MTU discovery is
// never enabled without Don't Fragment, whatever the spec says.
func (p *Program) Transport(df bool) Transport {
	t := p.transport
	h := p.QUICHints(df)
	if t.InitialPacketSize == 0 {
		t.InitialPacketSize = int(h.InitialPacketSize)
	}
	t.DisablePathMTUDiscovery = t.DisablePathMTUDiscovery || h.DisablePathMTUDiscovery
	return t
}
